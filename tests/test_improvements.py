"""Tests for the new improvements:
1. Folder and multi-file uploads (load_uploaded_files and load_local_path).
2. Test file detection (is_test_file) and test exclusion filter.
3. Gemini 5-in-1 batching logic.
"""
import io
import pytest
from starlette.testclient import TestClient
from app.main import app
from app.scanner import is_test_file, run_static_scan
from app.loader import SourceFile, load_uploaded_files, load_local_path
from app.gemini_client import build_batch_prompt, _BatchResponse, _BatchItemOut, _FixOut

client = TestClient(app)


def test_is_test_file_detection():
    assert is_test_file("tests/test_api.py") is True
    assert is_test_file("tests/sub/something.py") is True
    assert is_test_file("src/__tests__/app.spec.js") is True
    assert is_test_file("fixtures/mock_token.json") is True
    assert is_test_file("test/unit/runner.js") is True
    assert is_test_file("src/controllers/auth.test.mjs") is True
    assert is_test_file("test_auth.py") is True
    assert is_test_file("auth_test.py") is True

    # Real production files
    assert is_test_file("src/index.js") is False
    assert is_test_file("app/main.py") is False
    assert is_test_file("backend/app.py") is False
    assert is_test_file("models/user.py") is False


def test_load_uploaded_files():
    items = [
        ("my_project/app.py", b"import os\nos.system('echo hi')\n"),
        ("my_project/config.py", b"SECRET = 'super_secret_token_12345'\n"),
        ("my_project/tests/test_app.py", b"def test_one(): pass\n"),
        ("my_project/node_modules/bad.js", b"ignored content"),
    ]
    files, notes = load_uploaded_files(items)
    paths = [f.path for f in files]
    assert "app.py" in paths
    assert "config.py" in paths
    assert "tests/test_app.py" in paths
    assert not any("node_modules" in p for p in paths)


def test_scan_api_with_folder_files_upload():
    files = [
        ("files", ("proj/server.py", b"import os\nos.system('whoami')\n", "text/x-python")),
        ("files", ("proj/secret.py", b"API_KEY = 'secret_live_key_99999'\n", "text/x-python")),
    ]
    res = client.post("/scan", data={"consent": "true", "project_name": "FolderUploadApp"}, files=files)
    assert res.status_code == 200
    data = res.json()
    assert data["files_scanned"] == 2
    assert len(data["findings"]) >= 1


def test_scan_api_with_folder_path_and_ignore_tests(tmp_path):
    p = tmp_path / "my_local_proj"
    p.mkdir()
    (p / "main.py").write_text("import sqlite3\nconn = sqlite3.connect('x.db')\nconn.execute(f'SELECT * FROM t WHERE id={id}')\n")
    test_dir = p / "tests"
    test_dir.mkdir()
    (test_dir / "test_main.py").write_text("MOCK_SECRET = 'mock_secret_abcdef1234567890'\n")

    # Scan WITHOUT ignoring tests
    res1 = client.post("/scan", data={"consent": "true", "folder_path": str(p), "ignore_tests": "false"})
    assert res1.status_code == 200
    d1 = res1.json()
    test_findings = [f for f in d1["findings"] if f.get("is_test")]
    assert len(test_findings) >= 1
    assert any(not f.get("suppressed") for f in test_findings)

    # Scan WITH ignoring tests
    res2 = client.post("/scan", data={"consent": "true", "folder_path": str(p), "ignore_tests": "true"})
    assert res2.status_code == 200
    d2 = res2.json()
    test_findings_suppressed = [f for f in d2["findings"] if f.get("is_test")]
    assert len(test_findings_suppressed) >= 1
    # All test findings must be suppressed
    assert all(f.get("suppressed") for f in test_findings_suppressed)


def test_batch_prompt_and_schema():
    files = [
        SourceFile("main.py", "import os\nos.system('echo 1')\n"),
        SourceFile("tests/test.py", "API_KEY = 'mock_key_12345'\n")
    ]
    findings, _, _ = run_static_scan(files)
    assert len(findings) >= 2
    prompt = build_batch_prompt(findings)
    assert "Findings to review:" in prompt
    assert "main.py" in prompt

    # Verify JSON validation of _BatchResponse
    raw_json = """{
      "findings": [
        {
          "item_index": 0,
          "verdict": "confirmed",
          "verdict_reason": "Direct command execution.",
          "explanation": "Executes shell commands directly.",
          "fix": {
            "before": "os.system(cmd)",
            "after": "subprocess.run([cmd], check=True)",
            "steps": ["Avoid shell=True"]
          }
        }
      ]
    }"""
    batch = _BatchResponse.model_validate_json(raw_json)
    assert len(batch.findings) == 1
    assert batch.findings[0].verdict == "confirmed"


def test_apply_and_undo_fix_on_local_folder(tmp_path):
    p = tmp_path / "fixable_app"
    p.mkdir()
    app_file = p / "app.py"
    original_code = "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n"
    app_file.write_text(original_code, encoding="utf-8")

    res = client.post("/scan", data={"consent": "true", "folder_path": str(p), "use_gemini": "false"})
    assert res.status_code == 200
    data = res.json()
    assert data["source_path"] == str(p)
    c6 = next(f for f in data["findings"] if f["check_id"] == "C6")

    # Apply fix
    r_apply = client.post(f"/scan/{data['scan_id']}/findings/{c6['id']}/apply-fix")
    assert r_apply.status_code == 200
    assert r_apply.json()["applied"]["applied"] is True
    assert (p / "app.py.bak").read_text(encoding="utf-8") == original_code
    patched_text = app_file.read_text(encoding="utf-8")
    assert "debug=True" not in patched_text
    assert 'os.environ.get("FLASK_DEBUG")' in patched_text

    # Undo fix
    r_undo = client.post(f"/scan/{data['scan_id']}/findings/{c6['id']}/undo-fix")
    assert r_undo.status_code == 200
    assert r_undo.json()["restored"]["restored"] is True
    assert app_file.read_text(encoding="utf-8") == original_code


def test_apply_fix_blocks_path_traversal(tmp_path):
    from app.autofix import apply_finding_fix
    from app.models import Finding, Fix
    import pytest

    evil = Finding(
        id="F-99", check_id="C6", title="Debug", file="../../etc/passwd", line=1,
        evidence="debug=True", severity=3, confidence="high", risk=3.0, band="Medium",
        fix=Fix(before="a", after="b")
    )
    with pytest.raises(ValueError):
        apply_finding_fix(str(tmp_path), evil)

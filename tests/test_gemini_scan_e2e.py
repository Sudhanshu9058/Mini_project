import asyncio
import sys
from pathlib import Path

root_dir = Path(__file__).resolve().parent.parent
if str(root_dir) not in sys.path:
    sys.path.insert(0, str(root_dir))

from httpx import AsyncClient, ASGITransport
from app.main import app

async def main():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        r = await ac.post("/scan", data={"project_name": "LiveDemo", "consent": "true", "sample_id": "taskboard", "use_gemini": "true"})
        data = r.json()
        scan_id = data["scan_id"]
        print("Initial scan status:", data["status"], "AI status:", data["ai_status"])
        for i in range(25):
            await asyncio.sleep(2)
            sr = await ac.get(f"/scan/{scan_id}")
            st = sr.json()
            ai_status = st["ai_status"]
            print(f"Poll {i+1}: status={st['status']}, ai_status={ai_status}")
            if st["status"] == "complete":
                print("\nSUCCESS! Background Gemini AI enrichment completed!")
                print("Final AI Status:", ai_status)
                f0 = st["findings"][0]
                print(f"Finding 0: {f0['title']}")
                print(f"Verdict: {f0['verdict']}")
                print(f"AI Enriched: {f0['ai_enriched']}")
                print(f"Explanation: {f0['explanation'][:160]}...")
                return

if __name__ == "__main__":
    asyncio.run(main())

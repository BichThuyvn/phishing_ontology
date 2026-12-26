import asyncio
import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main


async def run():
    # url = "https://ntu.edu.vn/"
    # url = "https://www.google.com/"
    # url = "https://vnexpress.net/the-gioi"
    # url = "https://vi.wikipedia.org/wiki/.org"
    # url = "https://www.usa.gov/"
    url = "https://example.com/%73%65%63%75%72%65/%6c%6f%67%69%6e?a=1&b=2&c=3"
    


    async with main.lifespan(main.app):
        norm_url, domain = main.normalize_and_validate_url(url)
        analysis = main.analyze_url_risk(
            raw_url=url,
            normalized_url=norm_url,
            domain=domain,
            detector=main.app.state.detector,
            explainer=main.app.state.explainer,
        )
        print(json.dumps(analysis, indent=2, ensure_ascii=False))


asyncio.run(run())
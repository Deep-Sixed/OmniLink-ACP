"""5b benchmark: listing size and latency per calling profile, against the full
listing (the baseline), for synthetic catalogues of 10, 100 and 500 tools.

    python tests/benchmark_calling.py            # prints a Markdown table

Sizes are exact UTF-8 bytes of the tools/list result a client receives; tokens are
the documented bytes/4 estimate. Latency is the median of 20 listings after a
first (cold) one, through the real MCP front end on loopback."""
import asyncio
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from omnilink.auth import new_token  # noqa: E402
from omnilink.front import build_front  # noqa: E402
from omnilink.optimize import estimate_tokens, size  # noqa: E402

from conftest import client, serve  # noqa: E402
from test_front import Setup  # noqa: E402
from test_optimization import configured  # noqa: E402


async def timed_listing(url, token, rounds=20):
    async with client(url, token) as c:
        start = time.perf_counter()
        tools = await c.list_tools()
        cold = time.perf_counter() - start
        times = []
        for _ in range(rounds):
            start = time.perf_counter()
            await c.list_tools()
            times.append(time.perf_counter() - start)
    dumped = [t.model_dump(mode='json', by_alias=True, exclude_none=True) for t in tools]
    return dumped, cold, statistics.median(times)


async def run(n):
    with tempfile.TemporaryDirectory() as directory:
        carol = new_token()
        setup = Setup(Path(directory))
        setup.write(configured(setup, n, carol_token=carol))
        async with setup.runtime() as runtime:
            async with serve(build_front(runtime)) as url:
                rows = []
                for profile, token in (('full', setup.alice), ('compact', setup.bob), ('search', carol)):
                    tools, cold, warm = await timed_listing(url, token)
                    if profile == 'full':
                        tools = [t for t in tools if t['name'].startswith('many__')]
                    rows.append((profile, size(tools), cold, warm))
    return rows


async def main():
    print('| tools | profile | bytes | tokens (est.) | vs full | first listing | median listing |')
    print('| ---: | --- | ---: | ---: | ---: | ---: | ---: |')
    for n in (10, 100, 500):
        rows = await run(n)
        full = rows[0][1]
        for profile, nbytes, cold, warm in rows:
            print(f'| {n} | {profile} | {nbytes} | {estimate_tokens(nbytes)} | {nbytes / full:.0%} | '
                  f'{cold * 1000:.1f} ms | {warm * 1000:.1f} ms |')


if __name__ == '__main__':
    asyncio.run(main())

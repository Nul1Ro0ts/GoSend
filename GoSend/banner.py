import sys

BANNER = r"""
  ⬡ ── ⬡ ── ⬡
 ╱           ╲
⬡  ❯_ GoSend  ⬡
 ╲           ╱
  ⬡ ── ⬡ ── ⬡
|-------------------------------------|
|Made By Nul1Ro0ts                    |
|GitHub: https://github.com/Nul1Ro0ts |
|                                     |
|-------------------------------------|

"""

def show(stream=sys.stderr):
    """Print the GoSend banner. stderr by default so piped stdout stays clean."""
    stream.write(BANNER)
    stream.flush()
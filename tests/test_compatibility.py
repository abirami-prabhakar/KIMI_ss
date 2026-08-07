from fastapi import FastAPI

from kimi import __version__ as kimi_version
from sentinelai import __version__ as sentinelai_version
from sentinelai.main import app


def test_sentinelai_package_forwards_to_kimi() -> None:
    assert sentinelai_version == kimi_version
    assert isinstance(app, FastAPI)

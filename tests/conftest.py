import pytest

from benchmarks.world import build, load_scenarios


@pytest.fixture(scope="session")
def world(tmp_path_factory):
    return build(load_scenarios()[0], tmp_path_factory.mktemp("world"))

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

import samples  # noqa: E402

from pandora.analyze import Options, analyze  # noqa: E402


@pytest.fixture(scope="session")
def corpus(tmp_path_factory):
    built = samples.build(str(tmp_path_factory.mktemp("corpus")))
    if not built:
        pytest.skip("no C toolchain available to build the sample corpus")
    return built


@pytest.fixture(scope="session")
def reports(corpus):
    cache = {}

    def get(name: str):
        if name not in corpus:
            pytest.skip(f"sample {name} could not be built on this system")
        if name not in cache:
            cache[name] = analyze(corpus[name], Options())
        return cache[name]

    return get

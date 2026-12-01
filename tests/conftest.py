import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import pytest

import corpus


@pytest.fixture(scope="session")
def corpus_dir(tmp_path_factory):
    d = tmp_path_factory.mktemp("corpus")
    corpus.build(str(d))
    return str(d)

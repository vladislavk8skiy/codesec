import os
import sys
import uuid
from pathlib import Path

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo

import pytest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)

from publish import train_bundle
from async_store import Store

DATASET = os.path.join(ROOT, "data", "juliet-c-clang18-v1.csv")


@pytest.fixture(scope="session")
def dataset():
    from dataset import load_dataset
    return load_dataset(DATASET)


@pytest.fixture(scope="session")
def small_model(dataset):
    """Модель на реальном наборе с малым числом итераций (быстро)."""
    from train import fit_one
    model, test = fit_one(dataset.frame, alpha=0.05, languages=["C"], iterations=30, seed=1)
    return model, test


@pytest.fixture(scope="session")
def real_bundle():
    source = Path(__file__).resolve().parents[1] / "data" / "juliet-c-clang18-v1.csv"
    return train_bundle(str(source), alpha=0.05, iterations=30, seed=42, languages=["C"])


@pytest.fixture
def store():
    dsn = os.environ["POSTGRES_TEST_DSN"]
    schema = "test_ml_" + uuid.uuid4().hex
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
    isolated = Store(make_conninfo(dsn, options="-c search_path=" + schema))
    try:
        isolated.initialize()
        yield isolated
    finally:
        isolated.close()
        with psycopg.connect(dsn, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))

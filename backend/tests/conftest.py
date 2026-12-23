import pytest


@pytest.fixture(scope="session")
def api():
    """One API client for the whole run: the DB pool can be opened only once per process."""
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as c:
        yield c

import pytest
from fastapi.testclient import TestClient

from server.main import create_app


@pytest.fixture
def app(tmp_path):
    return create_app(tmp_path / "test.db")


@pytest.fixture
def client(app):
    return TestClient(app)


@pytest.fixture
def agent_key(app):
    return app.state.agents.add("test-agent")

from pathlib import Path

from fastapi.testclient import TestClient

from harness.config import HarnessConfig
from harness.core.memory import MissionStore
from harness.server.app import create_app


def saved_mission(runtime: Path, mission_id: str, config: dict | None = None) -> MissionStore:
    store = MissionStore(runtime / "missions" / mission_id)
    store.create_mission(mission_id=mission_id, prompt="Review", target="localhost", config=config)
    store.update_mission(mission_id, status="RUNNING")
    (store.mission_dir / "audit.jsonl").write_text("audit\n")
    (store.mission_dir / "tries.jsonl").write_text("tries\n")
    return store


def test_archived_chat_and_scoped_log_removal(tmp_path):
    app = create_app(HarnessConfig(), runtime_dir=tmp_path)
    runtime = app.state.runtime
    legacy_id, stored_id, live_id = "m-00000001", "m-00000002", "m-00000003"
    legacy = saved_mission(tmp_path, legacy_id)
    legacy.add_chat_message(legacy_id, "operator", "Archive <this> literally")
    legacy.add_chat_message(legacy_id, "system", "Phase 0a Intake complete for `localhost`: bounty `BP-0010` (0 rules).")
    stored = saved_mission(tmp_path, stored_id, {"bounty_id": "BP-0020"})
    saved_mission(tmp_path, live_id)
    runtime.missions[live_id] = object()
    runtime.event_logger.mark_run_started()
    runtime.event_logger.info("TEST", "TEST", "legacy", mission_id=legacy_id)
    runtime.event_logger.info("TEST", "TEST", "other", mission_id=stored_id)
    runtime.event_logger.info("TEST", "TEST", "legacy again", mission_id=legacy_id)
    with runtime.event_logger.path.open("a") as log:
        log.write("unparsed record\n")
    client = TestClient(app)
    headers = {"Content-Type": "application/json"}
    root = "/api/session-history"

    sessions = client.get(root).json()["sessions"]
    assert [(session["mission_id"], session["bounty_id"]) for session in sessions] == [
        (stored_id, "BP-0020"), (legacy_id, "BP-0010"),
    ]
    session = client.get(f"{root}/{legacy_id}").json()
    assert session["started_at"] and session["status"] == "RUNNING"
    assert session["chat_messages"][0]["content"] == "Archive <this> literally"
    assert client.get(root, headers={"Host": "invalid.example"}).status_code == 403
    assert client.delete(f"{root}/{live_id}", headers=headers).status_code == 409
    assert client.delete(f"{root}/{legacy_id}", headers={**headers, "Origin": "https://invalid.example"}).status_code == 403
    assert client.delete(f"{root}/{legacy_id}").status_code == 415
    assert client.delete(f"{root}/{legacy_id}", headers=headers).status_code == 200
    assert client.get(f"{root}/{legacy_id}").status_code == 404
    assert not legacy.mission_dir.exists()
    assert (stored.mission_dir / "tries.jsonl").exists()
    assert "unparsed record\n" in runtime.event_logger.path.read_text()
    assert [event["mission_id"] for event in runtime.event_logger.read_events()] == ["", stored_id]
    assert runtime.event_logger.info("TEST", "TEST", "new").seq == 5


def test_removal_can_be_retried_after_event_log_failure(tmp_path, monkeypatch):
    app = create_app(HarnessConfig(), runtime_dir=tmp_path)
    logger = app.state.runtime.event_logger
    mission_id = "m-00000001"
    saved_mission(tmp_path, mission_id)
    logger.info("TEST", "TEST", "archived event", mission_id=mission_id)
    client = TestClient(app)
    headers = {"Content-Type": "application/json"}
    root = "/api/session-history"

    def fail(_mission_id):
        raise OSError("permission denied")

    with monkeypatch.context() as mocks:
        mocks.setattr(logger, "remove_mission_events", fail)
        assert client.delete(f"{root}/{mission_id}", headers=headers).status_code == 500
    assert client.get(root).json() == {"sessions": [{"mission_id": mission_id, "removal_pending": True}]}
    assert client.delete(f"{root}/{mission_id}", headers=headers).status_code == 200
    assert client.get(root).json() == {"sessions": []}
    assert not logger.read_events(mission_id=mission_id)

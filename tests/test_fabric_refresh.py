from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace

from mncs_control_mcp.adapters import FabricAdapter


class FakeFabricClient:
    connect_calls: list[dict[str, object]] = []
    refresh_calls: list[dict[str, float]] = []
    report: object = None
    controller: object = None
    raised: Exception | None = None
    closed = False

    @classmethod
    def contract(cls) -> dict[str, object]:
        return {
            "package_version": "0.2.0a31",
            "contract_identity": "sha256:client-contract",
            "features": {
                "persistent_fleet_refresh": True,
                "classified_fleet_refresh": True,
            },
        }

    @classmethod
    def connect(
        cls, socket_path: object, *, client_identity: str, timeout: float,
    ) -> FakeFabricClient:
        cls.connect_calls.append({
            "socket_path": socket_path,
            "client_identity": client_identity,
            "timeout": timeout,
        })
        return cls()

    def controller_status(self) -> object:
        return self.controller

    def refresh_fleet(self, **kwargs: float) -> object:
        self.refresh_calls.append(kwargs)
        if self.raised is not None:
            raise self.raised
        return self.report

    def close(self) -> None:
        type(self).closed = True


def _fabric_module() -> SimpleNamespace:
    return SimpleNamespace(FabricClient=FakeFabricClient, __version__="0.2.0a31")


def _controller_status() -> dict[str, object]:
    return {
        "fabric_version": "0.2.0a31",
        "public_contract_identity": "sha256:" + "a" * 64,
        "service_features": {
            "persistent_fleet_refresh": True,
            "classified_fleet_refresh": True,
        },
        "service_capabilities": {"operations": {"fleet.refresh": True}},
    }


def _reset_fake() -> None:
    FakeFabricClient.connect_calls = []
    FakeFabricClient.refresh_calls = []
    FakeFabricClient.report = None
    FakeFabricClient.controller = _controller_status()
    FakeFabricClient.raised = None
    FakeFabricClient.closed = False


def test_fabric_refresh_is_fixed_bounded_and_aggregate_only(config, monkeypatch) -> None:
    _reset_fake()
    FakeFabricClient.report = {
        "outcome": "PARTIAL",
        "workers": [{
            "worker_id": "private-worker-name",
            "endpoint": "192.0.2.40",
            "refresh": "PASS",
            "capability_inventory_status": "STALE",
            "capability_observation_fresh": False,
        }, {
            "worker_id": "private-offline-worker",
            "refresh": "UNAVAILABLE",
            "capability_inventory_status": "UNAVAILABLE",
            "capability_observation_fresh": False,
        }],
    }
    adapter = FabricAdapter(replace(config, fabric_mode="service"))
    monkeypatch.setattr(adapter, "_module", _fabric_module)

    result = adapter.refresh_capability_inventory()

    assert result["status"] == "partial"
    assert result["refresh_outcome"] == "PARTIAL"
    assert result["worker_count"] == 2
    assert result["fresh_capability_inventory_count"] == 0
    assert FakeFabricClient.refresh_calls == [{
        "operation_deadline": 20.0,
        "per_worker_deadline": 5.0,
    }]
    assert FakeFabricClient.connect_calls == [{
        "socket_path": config.fabric_socket,
        "client_identity": config.fabric_consumer_identity,
        "timeout": config.fabric_service_timeout_seconds,
    }]
    assert FakeFabricClient.closed is True
    encoded = json.dumps(result, sort_keys=True)
    assert "private-worker-name" not in encoded
    assert "private-offline-worker" not in encoded
    assert "192.0.2.40" not in encoded
    assert result["worker_names_or_endpoints_included"] is False


def test_fabric_refresh_reports_fresh_inventory_only_on_aggregate_pass(
    config, monkeypatch,
) -> None:
    _reset_fake()
    FakeFabricClient.report = {
        "outcome": "PASS",
        "workers": [{
            "worker_id": "private-worker-name",
            "refresh": "PASS",
            "capability_inventory_status": "CURRENT",
            "capability_observation_fresh": True,
        }],
    }
    adapter = FabricAdapter(replace(config, fabric_mode="service"))
    monkeypatch.setattr(adapter, "_module", _fabric_module)

    result = adapter.refresh_capability_inventory()

    assert result["status"] == "pass"
    assert result["inventory_result"] == "fresh"
    assert result["fresh_capability_inventory_count"] == 1
    assert result["fabric_client_version"] == "0.2.0a31"
    assert result["fabric_controller_version"] == "0.2.0a31"
    assert result["fabric_controller_contract_identity"] == "sha256:" + "a" * 64
    assert "private-worker-name" not in json.dumps(result)


def test_fabric_refresh_does_not_promote_conflicting_aggregate_outcome(
    config, monkeypatch,
) -> None:
    _reset_fake()
    FakeFabricClient.report = {
        "outcome": "PARTIAL",
        "workers": [{
            "refresh": "PASS",
            "capability_inventory_status": "CURRENT",
            "capability_observation_fresh": True,
        }],
    }
    adapter = FabricAdapter(replace(config, fabric_mode="service"))
    monkeypatch.setattr(adapter, "_module", _fabric_module)

    result = adapter.refresh_capability_inventory()

    assert result["status"] == "partial"
    assert result["inventory_result"] == "partial"


def test_fabric_refresh_bounds_controller_identity_fields(config, monkeypatch) -> None:
    _reset_fake()
    FakeFabricClient.controller = {
        **_controller_status(),
        "fabric_version": "192.0.2.40",
        "public_contract_identity": "/private/controller.sock",
    }
    FakeFabricClient.report = {"outcome": "PASS", "workers": []}
    adapter = FabricAdapter(replace(config, fabric_mode="service"))
    monkeypatch.setattr(adapter, "_module", _fabric_module)

    result = adapter.refresh_capability_inventory()

    assert result["fabric_controller_version"] == "unknown"
    assert result["fabric_controller_contract_identity"] is None
    assert "/private/controller.sock" not in json.dumps(result)


def test_fabric_refresh_requires_persistent_service_mode(config, monkeypatch) -> None:
    _reset_fake()
    adapter = FabricAdapter(replace(config, fabric_mode="transitional"))
    monkeypatch.setattr(adapter, "_module", _fabric_module)

    result = adapter.refresh_capability_inventory()

    assert result["status"] == "fail"
    assert result["phase"] == "configuration"
    assert result["error_type"] == "PersistentServiceModeRequired"
    assert FakeFabricClient.connect_calls == []
    assert FakeFabricClient.refresh_calls == []


def test_fabric_refresh_classifies_transport_failure_without_details(config, monkeypatch) -> None:
    _reset_fake()
    FakeFabricClient.raised = FileNotFoundError("/private/controller/secret.sock")
    adapter = FabricAdapter(replace(config, fabric_mode="service"))
    monkeypatch.setattr(adapter, "_module", _fabric_module)

    result = adapter.refresh_capability_inventory()

    assert result["status"] == "fail"
    assert result["phase"] == "refresh"
    assert result["error_type"] == "FileNotFoundError"
    assert "/private/controller/secret.sock" not in json.dumps(result)


def test_refresh_summary_rejects_oversized_and_malformed_reports() -> None:
    for report in (
        {"workers": [{}] * (FabricAdapter.FABRIC_REFRESH_MAX_WORKERS + 1)},
        {"workers": [None]},
    ):
        import pytest

        with pytest.raises(ValueError):
            FabricAdapter._summarize_capability_refresh(report)

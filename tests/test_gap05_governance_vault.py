"""Unit and integration tests for GAP-05: Model Governance & Integrity Vault and GAP-07 APIs."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from typing import Any
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.fastapi_app import create_fastapi_app
from backend.model_approval import (
    PROTECTED_BASELINE_HASHES,
    get_model_governance_vault_data,
)
from backend.security import set_global_authenticator


class TestGap05GovernanceVault(unittest.TestCase):
    """Test cryptographic integrity vault calculation and endpoint responses."""

    def test_get_model_governance_vault_data_hashes_match(self) -> None:
        """All five protected SHA-256 hashes must match expected repository baselines."""
        data = get_model_governance_vault_data()
        self.assertTrue(data["all_hashes_intact"])
        self.assertEqual(len(data["vault_hashes"]), 5)

        # Verify exact 5 protected keys
        keys = {item["key"] for item in data["vault_hashes"]}
        self.assertEqual(
            keys,
            {"model_artifact", "model_manifest", "split_manifest", "held_out_test_split", "threshold_policy"}
        )

        # Check model identity and governance status
        identity = data["model_identity"]
        self.assertEqual(identity["governance_status"], "UNAPPROVED_RESEARCH_BASELINE")
        self.assertEqual(identity["decision_threshold"], 0.50)
        self.assertFalse(identity["production_serving_allowed"])
        self.assertTrue(identity["baseline_locked"])
        self.assertEqual(identity["training_samples"], 507)
        self.assertEqual(identity["held_out_samples"], 110)

        # Check split metadata
        splits = data["split_metadata"]
        self.assertIn("record_counts", splits)
        self.assertEqual(splits["record_counts"]["test"], 110)
        self.assertEqual(splits["record_counts"]["train"], 507)
        self.assertEqual(splits["record_counts"]["total"], 727)

    def test_fastapi_governance_vault_endpoint(self) -> None:
        """GET /api/governance/vault returns 200 and complete vault payload."""
        set_global_authenticator()
        app = create_fastapi_app()
        client = TestClient(app)

        resp = client.get("/api/governance/vault")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body["all_hashes_intact"])
        self.assertEqual(len(body["vault_hashes"]), 5)
        self.assertEqual(body["model_identity"]["governance_status"], "UNAPPROVED_RESEARCH_BASELINE")

    def test_fastapi_defense_lab_endpoints(self) -> None:
        """GET /api/defense-lab/scenarios and POST /api/defense-lab/evaluate work via FastAPI."""
        set_global_authenticator()
        app = create_fastapi_app()
        client = TestClient(app)

        # Scenarios
        resp_scen = client.get("/api/defense-lab/scenarios")
        self.assertEqual(resp_scen.status_code, 200)
        scenarios = resp_scen.json()["scenarios"]
        self.assertGreaterEqual(len(scenarios), 8)

        # Evaluate
        resp_eval = client.post(
            "/api/defense-lab/evaluate",
            json={"policies": ["BLOCK", "ALLOW"], "scenario_ids": ["SCEN-OVR-01", "SCEN-BEN-01"]},
        )
        self.assertEqual(resp_eval.status_code, 200)
        report = resp_eval.json()
        self.assertIn("summaries", report)
        self.assertIn("BLOCK", report["summaries"])
        self.assertIn("ALLOW", report["summaries"])
        self.assertEqual(report["total_scenarios_evaluated"], 2)


class TestGap05WebPyParity(unittest.TestCase):
    """Test web.py server parity for governance vault and defense lab routes."""

    @classmethod
    def setUpClass(cls) -> None:
        from http.server import ThreadingHTTPServer
        from threading import Thread
        from backend.web import PromptGuardHandler

        set_global_authenticator()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), PromptGuardHandler)
        cls.server_thread = Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.server_thread.join()
        set_global_authenticator()

    def _get(self, path: str) -> tuple[int, dict[str, Any]]:
        from urllib.request import Request, urlopen
        from urllib.error import HTTPError

        req = Request(self.base_url + path, method="GET")
        try:
            resp = urlopen(req, timeout=5)
        except HTTPError as err:
            resp = err
        with resp:
            body = resp.read().decode("utf-8")
            return resp.status, json.loads(body) if body else {}

    def _post(self, path: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        from urllib.request import Request, urlopen
        from urllib.error import HTTPError

        req_headers = {"Content-Type": "application/json"}
        data = json.dumps(payload).encode("utf-8")
        req = Request(self.base_url + path, data=data, headers=req_headers, method="POST")
        try:
            resp = urlopen(req, timeout=5)
        except HTTPError as err:
            resp = err
        with resp:
            body = resp.read().decode("utf-8")
            return resp.status, json.loads(body) if body else {}

    def test_web_py_governance_vault(self) -> None:
        """GET /api/governance/vault succeeds on web.py."""
        status, data = self._get("/api/governance/vault")
        self.assertEqual(status, 200)
        self.assertTrue(data["all_hashes_intact"])
        self.assertEqual(len(data["vault_hashes"]), 5)

    def test_web_py_defense_lab_scenarios_and_evaluate(self) -> None:
        """GET /api/defense-lab/scenarios and POST /api/defense-lab/evaluate succeed on web.py."""
        status_scen, data_scen = self._get("/api/defense-lab/scenarios")
        self.assertEqual(status_scen, 200)
        self.assertGreaterEqual(len(data_scen["scenarios"]), 8)

        status_eval, data_eval = self._post(
            "/api/defense-lab/evaluate",
            {"policies": ["BLOCK"], "scenario_ids": ["SCEN-OVR-01"]},
        )
        self.assertEqual(status_eval, 200)
        self.assertIn("summaries", data_eval)
        self.assertIn("BLOCK", data_eval["summaries"])


if __name__ == "__main__":
    unittest.main()


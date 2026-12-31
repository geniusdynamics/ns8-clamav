import hashlib
import importlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

MODULE_UUID = "3fd7ce9a-f85f-4ada-a18d-d3b8aac73bca"
CONSUMER_UUID = "ea83b0d2-1a8f-4cbe-8487-939194d891d0"


class Inventory:
    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def hexists(self, key, field):
        return key == "cluster/module_node" and field == "rspamd1"

    def hget(self, key, field):
        if key == "cluster/module_uuid" and field == "rspamd1":
            return CONSUMER_UUID
        return None

    def hgetall(self, _):
        return {}


class ClamAVModuleTests(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, {
            "AGENT_STATE_DIR": work, "AGENT_ID": "module/clamav1",
            "MODULE_ID": "clamav1", "MODULE_UUID": MODULE_UUID, "NODE_ID": "1",
            "AGENT_TASK_USER": "", "AGENT_TASK_ID": "",
        }))
        self.enterContext(patch.dict(sys.modules, {"agent": types.ModuleType("agent")}))
        self.addCleanup(sys.modules.pop, "clamav_module", None)
        self.module = importlib.import_module("clamav_module")
        self.enterContext(patch.object(self.module, "redis", return_value=Inventory()))
        self.enterContext(patch.object(self.module, "systemctl", return_value=True))
        self.enterContext(patch.object(self.module, "publish"))
        self.verifier = hashlib.sha256(secrets.token_urlsafe(32).encode()).hexdigest()
        self.request = {"consumer_module_id": "rspamd1", "consumer_module_uuid": CONSUMER_UUID,
                        "grant_secret": {"token_sha256": self.verifier}}

    def test_grants_require_inventory_and_reject_agent_callers(self):
        with patch.dict(os.environ, {"AGENT_TASK_USER": "module/rspamd1"}):
            with self.assertRaises(self.module.ConfigurationError) as thrown:
                self.module.authorize(self.request)
            self.assertEqual(thrown.exception.error, "administrator_required")
        with self.assertRaises(self.module.ConfigurationError) as thrown:
            self.module.authorize(self.request | {"consumer_module_uuid": MODULE_UUID})
        self.assertEqual(thrown.exception.error, "unknown_consumer")
        self.assertFalse(self.module.GRANTS.exists())

    def test_backup_restores_intent_without_reviving_grants(self):
        self.module.authorize(self.request)
        self.module.dump_links()
        self.assertNotIn(self.verifier, self.module.BACKUP_LINKS.read_text())
        self.assertNotIn(self.verifier, json.dumps(self.module.configuration()))
        self.module.revoke({"consumer_module_uuid": CONSUMER_UUID})
        self.module.restore(clone=False)
        restored = self.module.configuration()
        self.assertEqual(restored["consumers"], [])
        self.assertEqual([item["module_uuid"] for item in restored["pending_consumers"]], [CONSUMER_UUID])
        self.assertFalse(self.module.GRANTS.exists())
        self.module.authorize(self.request)
        self.assertEqual(self.module.configuration()["pending_consumers"], [])

    def test_clone_does_not_activate_policy_or_pending_links(self):
        self.module.authorize(self.request)
        self.module.dump_links()
        self.module.POLICY.write_text("{}")
        self.module.restore(clone=True)
        for path in (self.module.POLICY, self.module.GRANTS, self.module.BACKUP_LINKS, self.module.PENDING_LINKS):
            self.assertFalse(Path(path).exists())


if __name__ == "__main__":
    unittest.main()

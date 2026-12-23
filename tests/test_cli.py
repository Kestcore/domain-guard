import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from domainguard.cli import main
from domainguard.store import Store


class Cli(unittest.TestCase):
    def test_offline_flow(self):
        with tempfile.TemporaryDirectory() as d:
            env = {"DOMAINGUARD_DB": os.path.join(d, "dg.sqlite3"), "DOMAINGUARD_NEW_PASSWORD": "a long password 1"}
            imp = os.path.join(d, "domains.csv")
            with open(imp, "w") as fh:
                fh.write("domain,dkim_selectors\nacme.com,google\nbad domain,\nbeta.io,\n")
            out = io.StringIO()
            with mock.patch.dict(os.environ, env), redirect_stdout(out):
                main(["init-db"])
                main(["workspace-add", "Acme", "--brand", "Acme Agency", "--max-domains", "25"])
                main(["user-add", "alice", "--workspace", "Acme"])
                main(["import", imp, "--workspace", "Acme"])
                main(["channel-add", "--workspace", "Acme", "slack", "--url-env", "SLACK_URL"])
                main(["dmarc-ingest", "--dir", os.path.join(os.path.dirname(__file__), "fixtures", "dmarc")])
                main(["report", "--workspace", "Acme", "--out", os.path.join(d, "r.html")])
                main(["alerts", "--dry-run"])
            text = out.getvalue()
            self.assertIn("Added 2, already present 0, over limit 0, invalid 1.", text)
            self.assertIn('"forensic_dropped": 1', text)
            s = Store(env["DOMAINGUARD_DB"])
            self.assertEqual(s.one("SELECT config FROM channels")["config"], '{"url_env": "SLACK_URL"}')
            self.assertNotIn("a long password 1", "\n".join(s.db.iterdump()))
            self.assertIn("Acme Agency", open(os.path.join(d, "r.html")).read())


if __name__ == "__main__":
    unittest.main()

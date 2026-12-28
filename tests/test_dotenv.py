"""Platform config delivery via .env file (alternative to env vars).

Rules verified:
  * KEY=VALUE lines are loaded (quotes stripped, comments/blank skipped);
  * real environment variables win over the file (platform-injected
    BENCHMARK_* must never be overridden);
  * the loaded file is recorded on Config.env_file for diagnostics.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from config import Config  # noqa: E402

KEYS = ["AGENT_ENV_FILE", "AGENT_TOTAL_MINUTES", "AGENT_PARALLEL",
        "QUOTED_KEY", "BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY"]


class DotEnv(unittest.TestCase):
    def setUp(self):
        self._saved = {k: os.environ.get(k) for k in KEYS}

    def tearDown(self):
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_env_file_loaded_with_precedence(self):
        fd, path = tempfile.mkstemp(prefix="tsec-dotenv-", suffix=".env")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(
                "# comment line\n"
                "\n"
                "AGENT_TOTAL_MINUTES=460\n"          # env 已有 -> 不覆盖
                "AGENT_PARALLEL=\"3\"\n"             # 引号剥离
                "QUOTED_KEY='abc'\n"
                "no_equals_line_ignored\n"
                "export EXPORTED_KEY=1\n"
            )
        os.environ["AGENT_ENV_FILE"] = path
        os.environ["AGENT_TOTAL_MINUTES"] = "10"    # 真实环境变量优先
        os.environ.pop("AGENT_PARALLEL", None)
        os.environ.pop("QUOTED_KEY", None)
        os.environ.pop("EXPORTED_KEY", None)
        try:
            cfg = Config.from_env()
            self.assertEqual(cfg.total_minutes, 10)          # env 赢
            self.assertEqual(cfg.parallel, 3)                # .env 生效（引号剥离）
            self.assertEqual(os.environ.get("QUOTED_KEY"), "abc")
            self.assertEqual(os.environ.get("EXPORTED_KEY"), "1")
            self.assertIn(path, cfg.env_file)
        finally:
            os.unlink(path)

    def test_missing_env_file_is_silent(self):
        os.environ["AGENT_ENV_FILE"] = "/nonexistent/path/.env"
        # 仓库根目录现在有真实 .env（cwd 候选会命中）——chdir 到空目录隔离
        saved_cwd = os.getcwd()
        empty = tempfile.mkdtemp(prefix="tsec-empty-")
        os.chdir(empty)
        try:
            cfg = Config.from_env()
            self.assertEqual(cfg.env_file, "")
        finally:
            os.chdir(saved_cwd)


if __name__ == "__main__":
    unittest.main(verbosity=2)
"""2026-12-09 accuracy audit — app-side model defaults and upgrade map.

The app package keeps its own copy of the engine's model defaults and
previous-default upgrade map (it cannot import the payload at module load);
these tests keep the two in step and pin the dashboard menu behaviour."""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "payload" / "MailWarden" / "src"))
sys.path.insert(0, str(REPO / "app"))

import utils  # noqa: E402
from mailwarden_app import config_io  # noqa: E402


def test_app_defaults_match_engine():
    assert config_io.DEFAULT_SCREEN_MODEL == utils.DEFAULT_SCREEN_MODEL
    assert config_io.DEFAULT_CONFIRM_MODEL == utils.DEFAULT_CONFIRM_MODEL


def test_app_upgrade_map_matches_engine():
    assert config_io.LEGACY_MODEL_UPGRADES == utils._LEGACY_MODEL_UPGRADES


def test_default_config_uses_current_models():
    a = config_io.DEFAULT_CONFIG["anthropic"]
    assert a["screen_model"] == "claude-haiku-5-5"
    assert a["confirm_model"] == "claude-sonnet-5-5"
    assert a["model"] == "claude-haiku-5-5"


def test_model_menu_values_are_current_models():
    from mailwarden_app import dashboard
    singles = [v for _l, m, v in dashboard.MODEL_CHOICES if m == "single"]
    assert singles == ["claude-haiku-5-5", "claude-sonnet-5-5",
                       "claude-opus-5-5"]
    # Every previous menu value upgrades to an entry still in the menu, so a
    # saved single-model choice keeps its menu label.
    for old in ("claude-haiku-4-5-20251001", "claude-sonnet-4-6",
                "claude-opus-4-7"):
        assert config_io.upgrade_model_id(old) in singles

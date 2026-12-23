"""One made-up full week on test feeds. Also a script: prints the dry-run message without a database,
network, model or Telegram.

    uv run python tests/sample_week.py              # with the fake model
    uv run python tests/sample_week.py --model-off"""

import sys

from support import FakeRater, Web, at, dry_run, entry, feed, kev

from news_digest.rating import Outcome
from news_digest.store import MemoryStore


def sample_web() -> Web:
    return Web(
        {
            "cisa-ics": feed(
                entry(
                    "Example PLC firmware",
                    "https://cisa.test/a1",
                    at(22),
                    "<p>Affects CVE-2026-1111 and CVE-2026-2222</p>",
                ),
                entry(
                    "Example HMI", "https://cisa.test/a2", at(22), "See CVE-2026-2222"
                ),
                entry("Example RTU", "https://cisa.test/a3", at(23), "CVE-2026-2222"),
            ),
            "cert-vde": feed(
                entry("Example switch", "https://vde.test/a4", at(23), "No CVE named")
            ),
            "industrial-cyber": feed(
                entry(
                    "Attackers disrupt pumps at a regional water utility",
                    "https://ic.test/water",
                    at(24),
                    "Pumps at 3 sites stopped for 2,000 customers.",
                ),
                entry("Vendor names new sales chief", "https://ic.test/chief", at(23)),
            ),
            "securityweek-ot": feed(
                entry(
                    "Attackers disrupt pumps at regional water utility sites",
                    "https://sw.test/water",
                    at(25),
                ),
                entry(
                    "Malware & controllers: &lt;what&gt; changed",  # entities, as in real feeds
                    "https://sw.test/m?a=1&b=2",
                    at(26),
                ),
            ),
            "bsi-press": feed(
                entry(
                    "Neue Prüfregeln für KI in der Produktion",
                    "https://bsi.test/ki",
                    at(21),
                )
            ),
        },
        kev("CVE-2026-1111"),
    )


def sample_rater() -> FakeRater:
    return FakeRater(
        {
            "Attackers disrupt pumps at a regional water utility": {
                "importance": 3,
                "headline": "Attack stops water pumps at 3 sites",
                "why": "Check remote access to pump controllers; 2000 customers were affected.",
            },
            "Malware & controllers: <what> changed": Outcome(
                None, "unusable answer: x"
            ),
            "Neue Prüfregeln für KI in der Produktion": {
                "topic": "industrial_ai",
                "importance": 2,
                "headline": "New audit rules for AI in production",
                "why": 'Plan for audits of "smart" controls.',
            },
        }
    )


if __name__ == "__main__":
    off = "--model-off" in sys.argv
    print(dry_run(MemoryStore(), sample_web(), sample_rater(), model_off=off), end="")

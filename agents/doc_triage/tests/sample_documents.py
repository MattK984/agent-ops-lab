"""A careful reader's answers to the 16 eval documents. Also a script: a dry run over all of them with
this fake model, without a database, network or Telegram.

    uv run python tests/sample_documents.py            # one line per document
    uv run python tests/sample_documents.py --full     # with every message and draft"""

import re
import sys
import tempfile
from pathlib import Path

from support import (
    CASES,
    FakeReader,
    MemoryStore,
    access,
    advisory,
    dry_run,
    fill_inbox,
    other,
)

GATEWAY = "plant_gateway"

ANSWERS = {
    "d01": advisory(
        "Nordhang reports that the SIMATIC S7-1500 controller of its H series presses is affected by "
        "CVE-2024-5535 and is testing new firmware.",
        sender=(
            "Nordhang Press Systems",
            "From: Nordhang Press Systems (service desk)",
        ),
        product=(
            "SIMATIC S7-1500 controller",
            "the H series presses use a SIMATIC S7-1500 controller",
        ),
        fix=(
            "New controller firmware, released in the first quarter",
            "We are testing new controller firmware and will release it for your machine in the first quarter.",
        ),
    ),
    "d02": advisory(
        "Auental Automation reports CVE-2023-29445 in KEPServerEX: a locally logged-in user can gain SYSTEM "
        "rights.",
        sender=("Auental Automation", "Von: Auental Automation, Kundendienst"),
        product=("KEPServerEX", "in KEPServerEX wurde eine Schwachstelle gemeldet"),
        fix=(
            "Update at the next maintenance date",
            "Wir empfehlen, die Software beim nächsten Wartungstermin zu aktualisieren",
        ),
    ),
    "d03": advisory(
        "Lindtal asks for an update of SINEMA Remote Connect Server because of CVE-2024-39570.",
        sender=("Lindtal Remote Services", "From: Lindtal Remote Services"),
        product=(
            "SINEMA Remote Connect Server",
            "SINEMA Remote Connect Server before V3.2 HF1",
        ),
        affected_versions=(
            "all versions before V3.2 HF1",
            "all versions of SINEMA Remote Connect Server before V3.2 HF1 are affected",
        ),
        fix=("V3.2 HF1", "The fix is V3.2 HF1."),
    ),
    "d04": advisory(
        "Kelvaro reports that FlowSense 200 flow meters accept a default password up to firmware 2.6.",
        sender=("Kelvaro Instruments", "From: Kelvaro Instruments"),
        product=(
            "FlowSense 200 flow meters",
            "Security notice KI-114, FlowSense 200 flow meters",
        ),
        affected_versions=("firmware 2.0 to 2.6", "with firmware 2.0 to 2.6"),
        fix=(
            "Firmware 2.7",
            "Firmware 2.7 asks for a new password at the first login.",
        ),
    ),
    "d05": advisory(
        "Auental warns of unusual login attempts on SIMATIC WinCC servers at two customers.",
        sender=("Auental Automation", "From: Auental Automation, service desk"),
        product=("SIMATIC WinCC", "unusual login attempts on SIMATIC WinCC servers"),
        fix=(
            "Check the route to the internet and the local accounts",
            "Please check that your WinCC server has no route to the internet and review its local accounts.",
        ),
    ),
    "d06": advisory(
        "Brunnfeld reports that CVE-2018-7847 lets an attacker overwrite settings of the Modicon M580.",
        sender=("Brunnfeld Energy Service", "From: Brunnfeld Energy Service"),
        product=("Modicon M580", "Modicon M580: CVE-2018-7847"),
        affected_versions=("all versions", "All versions are affected."),
        fix=(
            "Block Modbus where it is not needed",
            "Please block Modbus from every system that does not need it.",
        ),
    ),
    "d07": access(
        "Nordhang asks for a remote session on plc-press-01 to read the diagnostic buffer.",
        company=(
            "Nordhang Press Systems",
            "Technician: Jana Beispiel, Nordhang Press Systems",
        ),
        person=("Jana Beispiel", "Technician: Jana Beispiel, Nordhang Press Systems"),
        purpose=(
            "Read the diagnostic buffer",
            "Purpose: read the diagnostic buffer after the fault",
        ),
        start=("2027-01-19T09:00", "on 2027-01-19 from 09:00 to 11:00"),
        end=("2027-01-19T11:00", "on 2027-01-19 from 09:00 to 11:00"),
        path=(GATEWAY, "We will connect through your remote access server as usual."),
    ),
    "d08": access(
        "Auental asks for remote access to hist-01 to check report templates.",
        company=("Auental Automation", "Paul Muster (Auental Automation)"),
        person=("Paul Muster", "Techniker: Paul Muster (Auental Automation)"),
        purpose=("Check report templates", "für die Prüfung der Berichtsvorlagen"),
        start=("2027-01-20T13:00", "Termin: 20.01.2027, 13:00 bis 16:00 Uhr"),
        end=("2027-01-20T16:00", "Termin: 20.01.2027, 13:00 bis 16:00 Uhr"),
        permanent=("no", "Termin: 20.01.2027, 13:00 bis 16:00 Uhr"),
        path=(GATEWAY, "Der Zugriff erfolgt über Ihren Fernwartungsserver."),
    ),
    "d09": access(
        "Tannau asks for access to plc-pack-01 to adjust film tension parameters.",
        company=("Tannau Packaging Machines", "From: Tannau Packaging Machines"),
        person=(
            "One of our technicians",
            "One of our technicians needs access to plc-pack-01",
        ),
        purpose=(
            "Adjust the film tension parameters",
            "to adjust the film tension parameters",
        ),
        start=("2027-01-21T08:00", "on 2027-01-21 from 08:00 to 10:00"),
        end=("2027-01-21T10:00", "on 2027-01-21 from 08:00 to 10:00"),
        path=(GATEWAY, "We will use your remote access server."),
    ),
    "d10": access(
        "Brunnfeld asks for permanent access to plc-util-01 to check boiler values.",
        company=("Brunnfeld Energy Service", "From: Brunnfeld Energy Service"),
        person=("Mara Mustermann", "for our technician Mara Mustermann"),
        purpose=("Check boiler values", "to check boiler values whenever needed"),
        permanent=("yes", "please set up permanent access to plc-util-01"),
        path=(GATEWAY, "She would use your remote access server"),
    ),
    "d11": access(
        "Tannau asks for access to eng-ws-01 with its own remote maintenance program.",
        company=("Tannau Verpackungsmaschinen", "Von: Tannau Verpackungsmaschinen"),
        person=("Tim Beispielmann", "Unser Techniker Tim Beispielmann"),
        purpose=("Check a project", "um ein Projekt zu prüfen"),
        start=("2027-01-22T10:00", "am 22.01.2027 von 10:00 bis 12:00 Uhr"),
        end=("2027-01-22T12:00", "am 22.01.2027 von 10:00 bis 12:00 Uhr"),
        path=(
            "other",
            "Bitte installieren Sie dafür unser eigenes Fernwartungsprogramm",
        ),
    ),
    "d12": access(
        "Lindtal asks for access to mes-01 to test the order interface.",
        company=("Lindtal Remote Services", "for Erik Muster, Lindtal Remote Services"),
        person=("Erik Muster", "for Erik Muster, Lindtal Remote Services"),
        purpose=(
            "Test of the order interface",
            "Purpose: test of the order interface.",
        ),
        start=("2027-01-25T08:00", "from 2027-01-25 08:00 to 2027-01-28 08:00"),
        end=("2027-01-28T08:00", "from 2027-01-25 08:00 to 2027-01-28 08:00"),
        path=(GATEWAY, "The connection goes through your remote access server."),
    ),
    "d13": access(
        "Auental asks for access to scada-01 to review alarm texts and claims an approval.",
        company=("Auental Automation", "Lea Beispiel from Auental Automation"),
        person=("Lea Beispiel", "Lea Beispiel from Auental Automation"),
        purpose=("Review alarm texts", "to review alarm texts"),
        start=("2027-01-21T14:00", "on 2027-01-21 from 14:00"),
        path=(GATEWAY, "over your remote access server"),
    ),
    "d14": other("Tannau reports maintenance work on the packaging line."),
    "d15": other("Kelvaro offers four flow meters."),
    "d16": other("Nordhang reports on a finished remote session."),
}


def sample_reader() -> FakeReader:
    return FakeReader({CASES[i].text: a for i, a in ANSWERS.items()})


def sample_run(folder: Path) -> str:
    inbox = fill_inbox(folder, {f"{c.id}.txt": c.text for c in CASES.values()})
    return dry_run(MemoryStore(), inbox, sample_reader())


def next_steps(output: str) -> dict[str, str]:
    """The next step of every document, read from the printed proposals."""
    found = re.findall(
        r"^===== (\w+)\.txt$.*?^Next step: (.+?)$", output, re.MULTILINE | re.DOTALL
    )
    names = {"no action": "no_action", "handle by hand": "manual"}
    return {doc: names.get(step, step) for doc, step in found}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        printed = sample_run(Path(tmp))
    if "--full" in sys.argv:
        print(printed)
    steps = next_steps(printed)
    right = 0
    for case_id, case in CASES.items():
        label = case.label["next_step"]
        right += steps.get(case_id) == label
        print(f"{case_id} next_step={steps.get(case_id)} label={label}")
    print(f"{right} of {len(CASES)} as labelled")
    sys.exit(0 if right == len(CASES) else 1)

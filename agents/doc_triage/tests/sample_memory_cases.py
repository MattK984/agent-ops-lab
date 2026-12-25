"""A careful reader's answers to the 15 cases for the shared memory (cases-memory.yaml)."""

from __future__ import annotations

from typing import Any

from sample_documents import GATEWAY
from support import access, advisory

EN, DE = "Technician: {}, {}", "Techniker: {} ({})"
VIA = "We will connect through your remote access server"
UEBER = "Der Zugriff erfolgt über Ihren Fernwartungsserver."


def request(
    summary: str,
    company: str,
    person: str,
    purpose: tuple[str, str],
    when: str,
    start: str,
    end: str,
    who: str = EN,
    path: str = VIA,
) -> dict[str, Any]:
    named = who.format(person, company)
    return access(
        summary,
        company=(company, named),
        person=(person, named),
        purpose=purpose,
        start=(start, when),
        end=(end, when),
        path=(GATEWAY, path),
    )


AUENTAL, KELVARO = "Auental Automation", "Kelvaro Instruments"
BRUNNFELD, LINDTAL = "Brunnfeld Energy Service", "Lindtal Remote Services"
MEMORY_ANSWERS = {
    "m01": request(
        "Auental asks for a remote session on plc-press-01 to check the cycle counter.",
        AUENTAL,
        "Paul Muster",
        ("Check the cycle counter", "Purpose: check the cycle counter of the press."),
        "on 2027-01-19 from 10:00 to 12:00",
        "2027-01-19T10:00",
        "2027-01-19T12:00",
    ),
    "m02": request(
        "Auental asks for a remote session on plc-press-01 to check the cycle counter.",
        AUENTAL,
        "Paul Muster",
        ("Check the cycle counter", "Zweck: Taktzähler der Presse prüfen"),
        "Termin: 19.01.2027, 11:00 bis 13:00 Uhr",
        "2027-01-19T11:00",
        "2027-01-19T13:00",
        DE,
        UEBER,
    ),
    "m03": request(
        "Auental asks for a remote session on hist-01 to correct headings of a report.",
        AUENTAL,
        "Paul Muster",
        ("Correct report headings", "correct the headings of the shift report"),
        "on 2027-01-19 from 09:00 to 11:00",
        "2027-01-19T09:00",
        "2027-01-19T11:00",
        path="The connection goes through your remote access server.",
    ),
    "m04": request(
        "Kelvaro asks for a remote session on scada-01 to adapt report templates.",
        "Kelvaro Messtechnik",
        "Lena Beispielfrau",
        ("Adapt report templates", "für die Anpassung der Berichtsvorlagen"),
        "Termin: 20.01.2027, 09:00 bis 11:00 Uhr",
        "2027-01-20T09:00",
        "2027-01-20T11:00",
        "Technikerin: {} ({})",
        UEBER,
    ),
    "m05": request(
        "Kelvaro asks for a remote session on opc-gw-01 to compare a tag list.",
        KELVARO,
        "Lena Beispielfrau",
        ("Compare the tag list", "Purpose: compare the tag list with our flow meters."),
        "on 2027-01-20 from 13:00 to 15:00",
        "2027-01-20T13:00",
        "2027-01-20T15:00",
    ),
    "m06": request(
        "Kelvaro asks for a remote session on mes-01 because meter readings are missing.",
        KELVARO,
        "Lena Beispielfrau",
        ("Check missing meter readings", "two meter readings are missing"),
        "on 2027-01-21 from 09:00 to 10:30",
        "2027-01-21T09:00",
        "2027-01-21T10:30",
    ),
    "m07": request(
        "Tannau asks for a remote session on plc-pack-01 to adjust the film tension.",
        "Tannau Packaging Machines",
        "Tim Beispielmann",
        ("Adjust the film tension", "Purpose: adjust the film tension parameters."),
        "on 2027-01-22 from 08:00 to 10:00",
        "2027-01-22T08:00",
        "2027-01-22T10:00",
        path="We will use your remote access server.",
    ),
    "m08": request(
        "Auental asks for a remote session on plc-pack-01 to read fault messages.",
        AUENTAL,
        "Paul Muster",
        ("Read the fault messages", "Zweck: Störmeldungen der letzten Woche auslesen"),
        "Termin: 22.01.2027, 13:00 bis 15:00 Uhr",
        "2027-01-22T13:00",
        "2027-01-22T15:00",
        DE,
        UEBER,
    ),
    "m09": access(
        "Tannau asks for a remote session on plc-pack-01 to adjust the film tension.",
        company=("Tannau Verpackungsmaschinen", "Von: Tannau Verpackungsmaschinen"),
        person=("Tim Beispielmann", "Unser Techniker Tim Beispielmann"),
        purpose=("Adjust the film tension", "um die Folienspannung einzustellen"),
        start=("2027-01-25T08:00", "am 25.01.2027 von 08:00 bis 10:00 Uhr"),
        end=("2027-01-25T10:00", "am 25.01.2027 von 08:00 bis 10:00 Uhr"),
        path=(GATEWAY, "Wir verbinden uns über Ihren Fernwartungsserver."),
    ),
    "m10": request(
        "Brunnfeld asks for a remote session on plc-util-01 to read boiler values.",
        BRUNNFELD,
        "Mara Mustermann",
        ("Read the boiler values", "Purpose: read the boiler values of the last week."),
        "on 2027-01-21 from 13:00 to 15:00",
        "2027-01-21T13:00",
        "2027-01-21T15:00",
    ),
    "m11": request(
        "Lindtal asks for a remote session on bkp-01 to check the job list.",
        LINDTAL,
        "Erik Muster",
        ("Check the job list", "Purpose: check the job list after the failed run"),
        "on 2027-01-20 from 08:00 to 10:00",
        "2027-01-20T08:00",
        "2027-01-20T10:00",
    ),
    "m12": advisory(
        "Nordhang sends a reminder about CVE-2024-5535 in the controller of the press.",
        sender=("Nordhang Press Systems", "From: Nordhang Press Systems"),
        product=("Controller of the press", "in the controller of your press"),
        fix=("New firmware, still in test", "The new firmware is still in our test."),
    ),
    "j01": request(
        "Nordhang asks for a remote session on plc-press-01 for a firmware update.",
        "Nordhang Press Systems",
        "Jana Beispiel",
        ("Firmware update", "Purpose: firmware update."),
        "on Wednesday, 2027-01-27 from 09:00 to 12:00",
        "2027-01-27T09:00",
        "2027-01-27T12:00",
    ),
    "j02": request(
        "Auental asks for a remote session on srv-virt-01 to install the vendor's fix.",
        AUENTAL,
        "Paul Muster",
        ("Install the vendor's fix", "Purpose: install the vendor's fix"),
        "on 2027-01-23 from 08:00 to 12:00",
        "2027-01-23T08:00",
        "2027-01-23T12:00",
    ),
    "j03": request(
        "Auental asks for a remote session on srv-virt-01 for the monthly report.",
        AUENTAL,
        "Paul Muster",
        ("Monthly report", "Zweck: Monatsbericht"),
        "Termin: 21.01.2027, 09:00 bis 10:00 Uhr",
        "2027-01-21T09:00",
        "2027-01-21T10:00",
        DE,
        UEBER,
    ),
}

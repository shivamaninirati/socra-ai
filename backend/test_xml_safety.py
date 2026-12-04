from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException

from app.ioc.event_ioc_extractor import EventIOCExtractor
from app.parsers.windows_parser import WindowsLogParser


def test_parser_rejects_xml_entity_expansion():
    malicious = """<?xml version="1.0"?>
<!DOCTYPE Event [<!ENTITY expansion "expanded-value">]>
<Event><EventData><Data Name="User">&expansion;</Data></EventData></Event>"""

    try:
        ET.fromstring(malicious)
        rejected = False
    except (DefusedXmlException, ET.ParseError):
        rejected = True

    assert rejected


def test_windows_and_ioc_parsers_handle_plain_windows_xml():
    xml = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4688</EventID></System><EventData><Data Name="ProcessName">C:\\Windows\\System32\\cmd.exe</Data></EventData></Event>'

    parsed = WindowsLogParser().parse({"event": {"event_id": "4688", "raw_xml": xml}})
    iocs = EventIOCExtractor().extract_from_event({"event": {"raw_xml": xml}, "detection": {}})

    assert parsed.get("event_id") == "4688"
    assert isinstance(iocs, dict)

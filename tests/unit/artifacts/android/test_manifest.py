import zipfile

from pathlib import Path

from launchpad.artifacts.android.manifest.manifest import CUR_DEVELOPMENT_SDK_VERSION, parse_min_sdk_version
from launchpad.artifacts.android.manifest.proto_xml import ProtoXmlUtils
from launchpad.artifacts.android.resources.proto import ProtobufResourceTable
from launchpad.artifacts.android.resources.protos.Resources_pb2 import (
    Item,
    Primitive,
    XmlAttribute,
    XmlElement,
)
from launchpad.artifacts.android.resources.protos.Resources_pb2 import (
    XmlNode as PbXmlNode,
)


def _build_proto_manifest(
    manifest_attrs: list[XmlAttribute],
    uses_sdk_attrs: list[XmlAttribute] | None = None,
    application_attrs: list[XmlAttribute] | None = None,
) -> bytes:
    root = PbXmlNode(
        element=XmlElement(
            name="manifest",
            attribute=manifest_attrs,
            child=[
                PbXmlNode(element=XmlElement(name="uses-sdk", attribute=uses_sdk_attrs or [])),
                *(
                    [PbXmlNode(element=XmlElement(name="application", attribute=application_attrs))]
                    if application_attrs is not None
                    else []
                ),
            ],
        )
    )
    return root.SerializeToString()


def test_parse_min_sdk_version_integer() -> None:
    assert parse_min_sdk_version("21") == 21


def test_parse_min_sdk_version_missing_defaults_to_1() -> None:
    assert parse_min_sdk_version(None) == 1
    assert parse_min_sdk_version("") == 1


def test_parse_min_sdk_version_known_codename() -> None:
    assert parse_min_sdk_version("IceCreamSandwich") == 14
    assert parse_min_sdk_version("Tiramisu") == 33


def test_parse_min_sdk_version_unknown_codename() -> None:
    assert parse_min_sdk_version("SomeFuturePreview") == CUR_DEVELOPMENT_SDK_VERSION


def test_proto_xml_fallback_resolves_version_code_by_resource_id() -> None:
    manifest_bytes = _build_proto_manifest(
        manifest_attrs=[
            XmlAttribute(name="package", value="com.example.app"),
            XmlAttribute(resource_id=0x0101021C, value="2.3.4"),
            XmlAttribute(resource_id=0x0101021B, compiled_item=Item(prim=Primitive(int_decimal_value=42))),
        ],
        uses_sdk_attrs=[
            XmlAttribute(resource_id=0x0101020C, compiled_item=Item(prim=Primitive(int_decimal_value=24))),
        ],
    )

    manifest = ProtoXmlUtils.proto_xml_to_android_manifest(manifest_bytes, [])

    assert manifest.package_name == "com.example.app"
    assert manifest.version_name == "2.3.4"
    assert manifest.version_code == "42"
    assert manifest.min_sdk_version == 24


def test_proto_xml_fallback_resolves_icon_by_resource_id() -> None:
    manifest_bytes = _build_proto_manifest(
        manifest_attrs=[XmlAttribute(name="package", value="com.example.app")],
        application_attrs=[
            XmlAttribute(resource_id=0x01010002, value="res/mipmap-anydpi-v26/ic_launcher.xml"),
            XmlAttribute(resource_id=0x01010001, value="Example App"),
        ],
    )

    manifest = ProtoXmlUtils.proto_xml_to_android_manifest(manifest_bytes, [])

    assert manifest.application is not None
    assert manifest.application.icon_path == "res/mipmap-anydpi-v26/ic_launcher.xml"
    assert manifest.application.label == "Example App"


def test_proto_xml_missing_version_code_does_not_fall_back_to_version_name() -> None:
    manifest_bytes = _build_proto_manifest(
        manifest_attrs=[
            XmlAttribute(name="package", value="com.example.app"),
            XmlAttribute(name="versionName", resource_id=0x0101021C, value="2.3.4"),
        ],
    )

    manifest = ProtoXmlUtils.proto_xml_to_android_manifest(manifest_bytes, [])

    assert manifest.version_name == "2.3.4"
    assert manifest.version_code is None


def test_proto_xml_missing_icon_does_not_match_voice_prompt_text() -> None:
    manifest_bytes = _build_proto_manifest(
        manifest_attrs=[XmlAttribute(name="package", value="com.example.app")],
        application_attrs=[
            XmlAttribute(name="label", resource_id=0x01010001, value="Example App"),
            XmlAttribute(name="voicePromptText", resource_id=0x01010254, value="say something"),
        ],
    )

    manifest = ProtoXmlUtils.proto_xml_to_android_manifest(manifest_bytes, [])

    assert manifest.application is not None
    assert manifest.application.icon_path is None
    assert manifest.application.label == "Example App"


def test_proto_xml_minimal_manifest_defaults() -> None:
    manifest_bytes = _build_proto_manifest(
        manifest_attrs=[XmlAttribute(name="package", value="com.example.app")],
    )

    manifest = ProtoXmlUtils.proto_xml_to_android_manifest(manifest_bytes, [])

    assert manifest.package_name == "com.example.app"
    assert manifest.version_name is None
    assert manifest.version_code is None
    assert manifest.min_sdk_version == 1
    assert manifest.application is None


def test_proto_xml_real_aab_manifest_without_attribute_names(hn_aab: Path) -> None:
    with zipfile.ZipFile(hn_aab) as zf:
        manifest_node = PbXmlNode.FromString(zf.read("base/manifest/AndroidManifest.xml"))
        res_table = ProtobufResourceTable(zf.read("base/resources.pb"))

    def strip_android_attr_names(node: PbXmlNode) -> None:
        if not node.HasField("element"):
            return
        for attr in node.element.attribute:
            if attr.resource_id:
                attr.name = ""
        for child in node.element.child:
            strip_android_attr_names(child)

    strip_android_attr_names(manifest_node)
    manifest = ProtoXmlUtils.proto_xml_to_android_manifest(manifest_node.SerializeToString(), [res_table])

    assert manifest.package_name == "com.emergetools.hackernews"
    assert manifest.version_code == "13"
    assert manifest.version_name == "1.0.2"
    assert manifest.min_sdk_version == 30
    assert manifest.application is not None
    assert manifest.application.icon_path == "res/mipmap-anydpi-v26/ic_launcher.xml"
    assert manifest.application.label == "Hacker News"

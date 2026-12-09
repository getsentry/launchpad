from launchpad.artifacts.android.manifest.manifest import CUR_DEVELOPMENT_SDK_VERSION, parse_min_sdk_version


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

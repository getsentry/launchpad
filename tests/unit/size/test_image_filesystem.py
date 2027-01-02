from launchpad.size.utils.image_filesystem import FileRecord, ImageFilesystem, normalize_layer_path


def _file(fs: ImageFilesystem, path: str, layer: int, size: int = 10, hash: str | None = None) -> FileRecord:
    record = FileRecord(path=path, layer=layer, size=size, hash=hash or f"{path}@{layer}")
    fs.add(record)
    return record


def _visible_paths(fs: ImageFilesystem) -> set[str]:
    return {r.path for r in fs.visible_files()}


def test_whiteout_hides_lower_file():
    fs = ImageFilesystem()
    fs.start_layer()
    keep = _file(fs, "etc/keep", 0)
    gone = _file(fs, "etc/gone", 0)
    fs.start_layer()
    fs.whiteout("etc/.wh.gone", 1)

    assert _visible_paths(fs) == {"etc/keep"}
    assert keep.visible
    assert gone.hidden_by == 1
    assert gone.hide_reason == "deleted"


def test_whiteout_of_directory_hides_whole_subtree():
    fs = ImageFilesystem()
    fs.start_layer()
    a = _file(fs, "app/tests/a.zip", 0)
    b = _file(fs, "app/tests/deep/b.zip", 0)
    _file(fs, "app/main.py", 0)
    fs.start_layer()
    fs.whiteout("app/.wh.tests", 1)

    assert _visible_paths(fs) == {"app/main.py"}
    assert a.hide_reason == b.hide_reason == "deleted"


def test_opaque_whiteout_only_hides_lower_layers():
    fs = ImageFilesystem()
    fs.start_layer()
    old = _file(fs, "usr/share/doc/old", 0)
    fs.start_layer()
    new = _file(fs, "usr/share/doc/new", 1)
    fs.whiteout("usr/share/doc/.wh..wh..opq", 1)

    assert _visible_paths(fs) == {"usr/share/doc/new"}
    assert old.hidden_by == 1
    assert new.visible


def test_overwrite_with_same_content_is_metadata_only():
    fs = ImageFilesystem()
    fs.start_layer()
    original = _file(fs, "app/src/main.py", 0, hash="same")
    fs.start_layer()
    chowned = _file(fs, "app/src/main.py", 1, hash="same")

    assert original.hide_reason == "metadata_only"
    assert chowned.visible
    assert list(fs.visible_files()) == [chowned]


def test_overwrite_with_different_content():
    fs = ImageFilesystem()
    fs.start_layer()
    original = _file(fs, "etc/config", 0, hash="v1")
    fs.start_layer()
    _file(fs, "etc/config", 1, hash="v2")

    assert original.hide_reason == "overwritten"


def test_file_replacing_directory_hides_its_contents():
    fs = ImageFilesystem()
    fs.start_layer()
    inner = _file(fs, "opt/tool/bin/tool", 0)
    fs.start_layer()
    _file(fs, "opt/tool", 1)

    assert _visible_paths(fs) == {"opt/tool"}
    assert inner.hide_reason == "overwritten"


def test_recreated_after_delete_is_visible():
    fs = ImageFilesystem()
    fs.start_layer()
    _file(fs, "tmp/x", 0)
    fs.start_layer()
    fs.whiteout("tmp/.wh.x", 1)
    fs.start_layer()
    again = _file(fs, "tmp/x", 2)

    assert _visible_paths(fs) == {"tmp/x"}
    assert again.visible


def test_normalize_layer_path():
    assert normalize_layer_path("./usr/bin/x") == "usr/bin/x"
    assert normalize_layer_path("/usr/bin/x") == "usr/bin/x"
    assert normalize_layer_path("usr/bin/") == "usr/bin"
    assert normalize_layer_path("./") is None
    assert normalize_layer_path("../../etc/passwd") == "etc/passwd"
    assert normalize_layer_path("usr/../../etc") == "etc"

# Copyright: (c) 2026, Acconeer AB <henrik.nilsson@acconeer.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

import errno
import warnings

import pytest

import smbclient
import smbclient._io as io
import smbclient.shutil
from smbclient._io import SMBRawIO
from smbclient._os import SMBDirEntry, SMBStatResult
from smbprotocol.exceptions import NoMoreFiles, SMBOSError
from smbprotocol.file_info import (
    FileAttributes,
    FileIdFullDirectoryInformation,
    FileNamesInformation,
)
from smbprotocol.header import NtStatus
from smbprotocol.open import DirectoryAccessMask
from smbprotocol.reparse_point import ReparseTags


@pytest.fixture
def raw(mocker):
    """Construct an SMBRawIO without opening any socket.

    SMBRawIO.__init__ normally calls get_smb_tree which establishes a connection.
    Patching that and Open lets the finalizer be exercised deterministically.
    """
    mock_tree = mocker.MagicMock()
    mocker.patch.object(io, "get_smb_tree", return_value=(mock_tree, "file"))
    mocker.patch.object(io, "Open")

    return SMBRawIO(r"\\server\share\file.txt", mode="r", share_access="r")


def test_del_does_not_close_a_connected_handle(raw):
    # The override must skip self.close() to avoid deadlocking the worker.
    raw.fd.connected = True

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", ResourceWarning)
        raw.__del__()

    raw.fd.close.assert_not_called()


def test_del_emits_resource_warning_for_leaked_handle(raw):
    raw.fd.connected = True

    with pytest.warns(ResourceWarning, match=r"unclosed SMB handle"):
        raw.__del__()


@pytest.mark.parametrize("mode, buffering", [("r+b", 0), ("r+b", -1), ("wb", -1), ("w", -1)])
def test_truncate_defaults_to_current_position(mocker, mode, buffering):
    mocker.patch.object(io, "get_smb_tree", side_effect=lambda path, **kwargs: (mocker.MagicMock(), path))
    mock_open = mocker.patch.object(io, "Open").return_value
    mock_open.end_of_file = 10
    mock_set_info = mocker.patch.object(io, "set_info")

    with smbclient.open_file(r"\\server\share\file.txt", mode=mode, buffering=buffering) as fd:
        fd.seek(4)

        assert fd.truncate() == 4
        assert fd.tell() == 4

    mock_set_info.assert_called_once()
    assert mock_set_info.call_args.args[1]["end_of_file"].get_value() == 4
    assert mock_open.end_of_file == 4


def _dir_entry(name, info_class=FileIdFullDirectoryInformation):
    entry = info_class()
    entry["file_name"] = name.encode("utf-16-le")
    return entry


@pytest.fixture
def dir_listing(mocker):
    """Sets the file names the server returns for a directory listing without opening any socket."""
    mocker.patch.object(io, "get_smb_tree", side_effect=lambda path, **kwargs: (mocker.MagicMock(), path))
    mock_open = mocker.patch.object(io, "Open")

    def set_names(*names, info_class=FileIdFullDirectoryInformation):
        entries = [_dir_entry(n, info_class=info_class) for n in names]
        mock_open.return_value.query_directory.side_effect = [entries, NoMoreFiles()]

    return set_names


INVALID_ENTRY_NAMES = [
    "../../escaped.txt",
    "/absolute.txt",
    "sub/file.txt",
    "..\\..\\escaped.txt",
    "\\\\other-server\\share\\file.txt",
    "C:file.txt",
    "C:\\absolute.txt",
    "file.txt\x00",
    "",
]


def test_query_directory_valid_entry_names(dir_listing):
    names = [".", "..", "file.txt", "..file", "file..txt", "...", "file with space", "café", "~$file.docx"]
    dir_listing(*names)

    dir_io = io.SMBDirectoryIO(r"\\server\share\dir", share_access="r")
    actual = [e["file_name"].get_value().decode("utf-16-le") for e in dir_io.query_directory("*", None)]

    assert actual == names


@pytest.mark.parametrize("name", INVALID_ENTRY_NAMES)
def test_query_directory_invalid_entry_name(dir_listing, name):
    dir_listing("file.txt", name, "other.txt")

    dir_io = io.SMBDirectoryIO(r"\\server\share\dir", share_access="r")
    entries = dir_io.query_directory("*", None)

    assert next(entries)["file_name"].get_value().decode("utf-16-le") == "file.txt"
    with pytest.raises(SMBOSError) as err:
        next(entries)

    assert isinstance(err.value, OSError)
    assert err.value.errno == errno.EINVAL
    assert err.value.ntstatus == NtStatus.STATUS_OBJECT_NAME_INVALID
    assert err.value.filename == r"\\server\share\dir"
    if name:
        assert f"Server returned the file name {name!r} in the directory listing" in str(err.value)
    else:
        assert "Server returned an empty file name in the directory listing" in str(err.value)


@pytest.mark.parametrize(
    "name, expected",
    [
        (
            "sub\\file:name.txt",
            "[Error 22] [NtStatus 0xc0000033] Server returned the file name 'sub\\\\file:name.txt' in the directory "
            "listing which contains the invalid character '\\\\', ':', the server may be configured to not mangle file "
            "names that are invalid for SMB: '\\\\server\\share\\dir'",
        ),
        (
            "file:name.txt",
            "[Error 22] [NtStatus 0xc0000033] Server returned the file name 'file:name.txt' in the directory listing "
            "which contains the invalid character ':', the server may be configured to not mangle file names that are "
            "invalid for SMB: '\\\\server\\share\\dir'",
        ),
        (
            # These can never be in a file name so there is no hint about the server configuration.
            "../..\\file.txt",
            "[Error 22] [NtStatus 0xc0000033] Server returned the file name '../..\\\\file.txt' in the directory "
            "listing which contains the invalid character '\\\\', '/': '\\\\server\\share\\dir'",
        ),
        (
            "file\x00",
            "[Error 22] [NtStatus 0xc0000033] Server returned the file name 'file\\x00' in the directory listing "
            "which contains the invalid character '\\x00': '\\\\server\\share\\dir'",
        ),
        (
            "",
            "[Error 22] [NtStatus 0xc0000033] Server returned an empty file name in the directory listing: "
            "'\\\\server\\share\\dir'",
        ),
    ],
)
def test_query_directory_invalid_entry_name_message(dir_listing, name, expected):
    dir_listing(name)

    dir_io = io.SMBDirectoryIO(r"\\server\share\dir", share_access="r")
    with pytest.raises(SMBOSError) as err:
        next(dir_io.query_directory("*", None))

    assert str(err.value) == expected.replace("Error 22", f"Error {errno.EINVAL}")


@pytest.mark.parametrize("name", INVALID_ENTRY_NAMES)
def test_listdir_invalid_entry_name(dir_listing, name):
    dir_listing("file.txt", name, info_class=FileNamesInformation)

    with pytest.raises(SMBOSError, match="Server returned"):
        smbclient.listdir(r"\\server\share\dir")


@pytest.mark.parametrize("name", INVALID_ENTRY_NAMES)
def test_scandir_invalid_entry_name(dir_listing, name):
    dir_listing("file.txt", name)

    with smbclient.scandir(r"\\server\share\dir") as scan_gen:
        assert next(scan_gen).name == "file.txt"
        with pytest.raises(SMBOSError, match="Server returned"):
            next(scan_gen)


def test_walk_invalid_entry_name(dir_listing):
    dir_listing("file.txt", "../../escaped.txt")
    errors = []

    actual = list(smbclient.walk(r"\\server\share\dir", onerror=errors.append))

    assert actual == []
    assert len(errors) == 1
    assert errors[0].errno == errno.EINVAL


@pytest.mark.parametrize("name", ["../../escaped.txt", "ABSOLUTE"])
def test_copytree_to_local_invalid_entry_name(dir_listing, mocker, tmp_path, name):
    # The server must not be able to have a file written outside of the local destination directory.
    if name == "ABSOLUTE":
        name = str(tmp_path / "escaped.txt")
    dir_listing("file.txt", name)
    copy_mock = mocker.MagicMock()
    dst = tmp_path / "parent" / "dst"
    dst.parent.mkdir()

    with pytest.raises(SMBOSError, match="Server returned"):
        smbclient.shutil.copytree(r"\\server\share\dir", str(dst), copy_function=copy_mock)

    assert copy_mock.call_count == 0
    assert list(tmp_path.iterdir()) == [dst.parent]
    assert list(dst.parent.iterdir()) == []


def test_scandir_entry_stat_uses_scandir_kwargs(mocker):
    mocker.patch.object(io, "get_smb_tree", side_effect=lambda path, **kwargs: (mocker.MagicMock(), path))
    link = _dir_entry("link")
    link["file_attributes"] = FileAttributes.FILE_ATTRIBUTE_REPARSE_POINT
    link["ea_size"] = ReparseTags.IO_REPARSE_TAG_SYMLINK
    mocker.patch.object(io, "Open").return_value.query_directory.side_effect = [
        [_dir_entry("file.txt"), link],
        NoMoreFiles(),
    ]
    mock_stat = mocker.patch.object(smbclient._os, "stat")
    mock_stat.return_value = SMBStatResult._make([0] * len(SMBStatResult._fields))
    mock_lstat = mocker.patch.object(smbclient._os, "lstat")
    cache = {}
    kwargs = {"username": "user", "password": "pass", "port": 8445, "connection_cache": cache}

    with smbclient.scandir(
        r"\\server\share\dir", desired_access=DirectoryAccessMask.GENERIC_READ, **kwargs
    ) as scan_gen:
        file_entry, link_entry = scan_gen

    file_entry.stat()
    link_entry.stat()
    link_entry.stat(follow_symlinks=False)
    SMBDirEntry.from_path(r"\\server\share\target", **kwargs).stat(follow_symlinks=False)

    assert [c.args[0] for c in mock_lstat.call_args_list] == [
        r"\\server\share\dir\file.txt",
        r"\\server\share\dir\link",
        r"\\server\share\target",
    ]
    assert [c.args[0] for c in mock_stat.call_args_list] == [r"\\server\share\dir\link", r"\\server\share\target"]
    for call in mock_lstat.call_args_list + mock_stat.call_args_list:
        assert call.kwargs == {**call.kwargs, **kwargs}
        assert "desired_access" not in call.kwargs


@pytest.mark.parametrize("symlinks", [False, True])
def test_copytree_copystat_uses_copytree_kwargs(mocker, symlinks):
    mocker.patch.object(io, "get_smb_tree", side_effect=lambda path, **kwargs: (mocker.MagicMock(), path))
    link = _dir_entry("link")
    link["file_attributes"] = FileAttributes.FILE_ATTRIBUTE_REPARSE_POINT
    link["ea_size"] = ReparseTags.IO_REPARSE_TAG_SYMLINK
    mocker.patch.object(io, "Open").return_value.query_directory.side_effect = [[link], NoMoreFiles()]
    mocker.patch.object(smbclient.shutil, "makedirs")
    mocker.patch.object(smbclient.shutil, "readlink", return_value=r"\\server\share\target")
    mocker.patch.object(smbclient.shutil, "symlink")
    mocker.patch.object(smbclient.shutil.SMBDirEntry, "from_path").return_value.is_dir.return_value = False
    mock_copystat = mocker.patch.object(smbclient.shutil, "copystat")
    kwargs = {"username": "user", "password": "pass", "port": 8445, "connection_cache": {}}

    smbclient.shutil.copytree(
        r"\\server\share\src",
        r"\\server\share\dst",
        symlinks=symlinks,
        copy_function=mocker.MagicMock(),
        desired_access=DirectoryAccessMask.GENERIC_READ,
        **kwargs,
    )

    expected = [mocker.call(r"\\server\share\src", r"\\server\share\dst", **kwargs)]
    if symlinks:
        expected.insert(
            0, mocker.call(r"\\server\share\src\link", r"\\server\share\dst\link", follow_symlinks=False, **kwargs)
        )
    assert mock_copystat.call_args_list == expected


def test_copytree_local_to_local_with_kwargs(tmp_path):
    (tmp_path / "src" / "sub").mkdir(parents=True)

    smbclient.shutil.copytree(str(tmp_path / "src"), str(tmp_path / "dst"), username="user", port=8445)

    assert (tmp_path / "dst" / "sub").is_dir()

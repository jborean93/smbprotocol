# Copyright: (c) 2020, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

import logging
import struct

import pytest

import smbclient._io as io
import smbclient._pool as pool
from smbprotocol.dfs import DFSReferralResponse
from smbprotocol.exceptions import (
    BadNetworkName,
    InvalidParameter,
    ObjectPathNotFound,
    SMBOSError,
)
from smbprotocol.header import NtStatus

from .conftest import DC_REFERRAL, DOMAIN_NAME, DOMAIN_REFERRAL


@pytest.fixture()
def reset_config():
    config = pool.ClientConfig()
    client_guid = config.client_guid
    username = config.username
    password = config.password
    domain_controller = config.domain_controller
    skip_dfs = config.skip_dfs

    yield

    config.set(
        client_guid=client_guid,
        username=username,
        password=password,
        skip_dfs=skip_dfs,
        domain_controller=domain_controller,
    )
    config._domain_cache = []
    config._referral_cache = []


def test_client_config_private_key(reset_config):
    with pytest.raises(ValueError, match="Cannot set private attribute _domain_controller"):
        pool.ClientConfig().set(_domain_controller="test")


def test_set_config_option(reset_config):
    pool.ClientConfig(username="test")
    assert pool.ClientConfig().username == "test"
    pool.ClientConfig(username=None)
    assert not pool.ClientConfig().username


def test_config_domain_cache(reset_config, monkeypatch, mocker):
    dfs_mock = mocker.MagicMock()
    dfs_mock.return_value = DOMAIN_REFERRAL
    monkeypatch.setattr(pool, "get_smb_tree", mocker.MagicMock())
    monkeypatch.setattr(pool, "dfs_request", dfs_mock)

    config = pool.ClientConfig()

    domain_referral = config.lookup_domain(DOMAIN_NAME)
    assert domain_referral is None

    config.domain_controller = DOMAIN_NAME
    domain_referral = config.lookup_domain(DOMAIN_NAME)
    assert domain_referral.domain_name == "\\%s" % DOMAIN_NAME
    assert dfs_mock.call_count == 1
    assert dfs_mock.call_args[0][1] == ""


def test_config_domain_cache_not_dfs_endpoint(reset_config, monkeypatch, mocker):
    dfs_mock = mocker.MagicMock()
    dfs_mock.side_effect = InvalidParameter()
    warning_mock = mocker.MagicMock()
    monkeypatch.setattr(pool, "get_smb_tree", mocker.MagicMock())
    monkeypatch.setattr(pool, "dfs_request", dfs_mock)
    monkeypatch.setattr(pool.log, "warning", warning_mock)

    config = pool.ClientConfig()
    config.domain_controller = DOMAIN_NAME

    domain_referral = config.lookup_domain(DOMAIN_NAME)
    assert domain_referral is None
    assert warning_mock.call_count == 1
    assert "cannot use as DFS domain cache source" in warning_mock.call_args[0][0]


def test_reset_connection_error_fail(mocker):
    connection_mock = mocker.MagicMock()
    connection_mock.disconnect.side_effect = Exception("exception")

    with pytest.raises(Exception, match="exception"):
        pool.reset_connection_cache(connection_cache={"conn": connection_mock})


def test_reset_connection_error_warning(mocker, caplog):
    connection_mock = mocker.MagicMock()
    connection_mock.disconnect.side_effect = Exception("exception")

    with caplog.at_level(logging.WARNING):
        pool.reset_connection_cache(fail_on_error=False, connection_cache={"conn": connection_mock})

        assert "Failed to close connection conn" in caplog.text


def test_dfs_referral_no_links_no_domain(reset_config, monkeypatch, mocker):
    no_referral = DFSReferralResponse()
    no_referral["path_consumed"] = 0
    no_referral["number_of_referrals"] = 0
    dfs_mock = mocker.MagicMock()
    dfs_mock.side_effect = [no_referral]

    tree_mock = mocker.MagicMock()
    tree_mock.side_effect = (BadNetworkName(), None)

    monkeypatch.setattr(pool, "dfs_request", dfs_mock)
    monkeypatch.setattr(pool.TreeConnect, "connect", tree_mock)
    monkeypatch.setattr(pool, "_get_session", mocker.MagicMock())

    with pytest.raises(ObjectPathNotFound):
        pool.get_smb_tree(r"\\server\dfs")


def test_dfs_referral_no_links_from_domain(reset_config, monkeypatch, mocker):
    actual_get_smb_tree = pool.get_smb_tree

    no_referral = DFSReferralResponse()
    no_referral["path_consumed"] = 0
    no_referral["number_of_referrals"] = 0
    dfs_mock = mocker.MagicMock()
    dfs_mock.side_effect = [DOMAIN_REFERRAL, DC_REFERRAL, no_referral]

    monkeypatch.setattr(pool, "dfs_request", dfs_mock)
    monkeypatch.setattr(pool, "get_smb_tree", mocker.MagicMock())
    config = pool.ClientConfig()
    config.domain_controller = DOMAIN_NAME

    with pytest.raises(ObjectPathNotFound):
        actual_get_smb_tree(rf"\\{DOMAIN_NAME}\dfs")


def test_get_smb_tree_uses_dfs_by_default(reset_config, monkeypatch, mocker):
    connect_mock = mocker.MagicMock()
    monkeypatch.setattr(pool.TreeConnect, "connect", connect_mock)
    monkeypatch.setattr(pool, "_get_session", mocker.MagicMock())

    pool.get_smb_tree(r"\\server\share\file.txt")

    assert connect_mock.call_args.kwargs["use_dfs"] is True


def test_get_smb_tree_skip_dfs_disables_dfs_on_tree(reset_config, monkeypatch, mocker):
    connect_mock = mocker.MagicMock()
    monkeypatch.setattr(pool.TreeConnect, "connect", connect_mock)
    monkeypatch.setattr(pool, "_get_session", mocker.MagicMock())
    pool.ClientConfig(skip_dfs=True)

    pool.get_smb_tree(r"\\server\share\file.txt")

    assert connect_mock.call_args.kwargs["use_dfs"] is False


def test_get_smb_tree_skip_dfs_does_not_request_root_referral(reset_config, monkeypatch, mocker):
    dfs_mock = mocker.MagicMock()
    monkeypatch.setattr(pool, "dfs_request", dfs_mock)
    monkeypatch.setattr(pool.TreeConnect, "connect", mocker.MagicMock(side_effect=(BadNetworkName(), None)))
    monkeypatch.setattr(pool, "_get_session", mocker.MagicMock())
    pool.ClientConfig(skip_dfs=True)

    with pytest.raises(BadNetworkName):
        pool.get_smb_tree(r"\\server\dfs")

    assert dfs_mock.call_count == 0


def test_resolve_dfs_referral_no_links(reset_config, monkeypatch, mocker):
    no_referral = DFSReferralResponse()
    no_referral["path_consumed"] = 0
    no_referral["number_of_referrals"] = 0
    dfs_mock = mocker.MagicMock()
    dfs_mock.side_effect = [no_referral]
    monkeypatch.setattr(io, "dfs_request", dfs_mock)

    raw_io = mocker.MagicMock()
    raw_io.name = r"\\server\dfs"
    raw_io.fd.tree_connect.is_dfs_share = True
    raw_io._SMBRawIO__kwargs = {}

    with pytest.raises(ObjectPathNotFound):
        list(io._resolve_dfs(raw_io))


def test_raw_io_translates_smb_response_to_os_error(mocker):
    # Anything escaping get_smb_tree here must surface as OSError so the
    # rmtree, remove, rmdir, and scandir error paths route it correctly.
    mocker.patch.object(io, "get_smb_tree", side_effect=BadNetworkName())

    path = r"\\server\share\missing"
    with pytest.raises(SMBOSError) as exc_info:
        io.SMBRawIO(path)

    assert exc_info.value.ntstatus == NtStatus.STATUS_BAD_NETWORK_NAME
    assert exc_info.value.filename == path


def _pooled_session(mocker, encrypt_data=False, supports_encryption=True, encryption_key=b"\x01" * 16):
    connection = mocker.MagicMock()
    connection.transport.connected = True
    connection.supports_encryption = supports_encryption

    session = mocker.MagicMock(spec=["username", "encrypt_data", "encryption_key", "signing_required"])
    session.username = "user"
    session.encrypt_data = encrypt_data
    session.encryption_key = encryption_key
    session.signing_required = True
    connection.session_table = {1: session}

    return {"server:445": connection}, session


def test_register_session_enables_encryption_on_existing_session(mocker):
    cache, session = _pooled_session(mocker)

    actual = pool.register_session("server", username="user", encrypt=True, connection_cache=cache)

    assert actual is session
    assert session.encrypt_data is True
    assert session.signing_required is False


def test_register_session_existing_session_encrypt_not_specified(mocker):
    cache, session = _pooled_session(mocker)

    actual = pool.register_session("server", username="user", connection_cache=cache)

    assert actual is session
    assert session.encrypt_data is False
    assert session.signing_required is True


def test_register_session_cannot_disable_encryption_on_existing_session(mocker):
    cache, session = _pooled_session(mocker, encrypt_data=True)

    with pytest.raises(ValueError, match="Cannot disable encryption on an already negotiated session"):
        pool.register_session("server", username="user", encrypt=False, connection_cache=cache)

    assert session.encrypt_data is True


@pytest.mark.parametrize(
    "supports_encryption, encryption_key",
    [
        (False, b"\x01" * 16),  # Dialect or server does not support encryption
        (None, b"\x01" * 16),  # SMB 2.x
        (True, None),  # Guest or anonymous session
    ],
)
def test_register_session_cannot_enable_encryption_when_unsupported(mocker, supports_encryption, encryption_key):
    cache, session = _pooled_session(mocker, supports_encryption=supports_encryption, encryption_key=encryption_key)

    with pytest.raises(ValueError, match="Cannot enable encryption on an already negotiated session"):
        pool.register_session("server", username="user", encrypt=True, connection_cache=cache)

    assert session.encrypt_data is False
    assert session.signing_required is True


def _dfs_referral(*entries):
    """Builds a DFS referral response with a V4 entry for each (dfs_path, target_path) specified."""
    entry_size = 34
    b_entries = b""
    b_strings = b""
    for idx, (dfs_path, target_path) in enumerate(entries):
        b_dfs_path = dfs_path.encode("utf-16-le") + b"\x00\x00"
        b_target_path = target_path.encode("utf-16-le") + b"\x00\x00"

        # The offsets are relative to the start of the entry they are for.
        dfs_path_offset = ((len(entries) - idx) * entry_size) + len(b_strings)
        target_path_offset = dfs_path_offset + len(b_dfs_path)
        b_entries += struct.pack(
            "<HHHHIHHH16s",
            4,
            entry_size,
            1,
            0,
            300,
            dfs_path_offset,
            dfs_path_offset,
            target_path_offset,
            b"",
        )
        b_strings += b_dfs_path + b_target_path

    referral = DFSReferralResponse()
    referral.unpack(struct.pack("<HHI", 0, len(entries), 0) + b_entries + b_strings)
    return referral


@pytest.mark.parametrize(
    "dfs_path, request_path",
    [
        (r"\server\dfs", r"\server\dfs"),
        (r"\server\dfs", r"\server\dfs\folder\file.txt"),
        (r"\server\dfs\link", r"\server\dfs\link\file.txt"),
        (r"\server", r"\server\dfs"),
    ],
)
def test_cache_referral_for_requested_path(reset_config, dfs_path, request_path):
    config = pool.ClientConfig()
    request_components = [p for p in request_path.split("\\") if p]

    config.cache_referral(_dfs_referral((dfs_path, r"\target\share")), request_components)

    actual = config.lookup_referral(request_components)
    assert actual.dfs_path == dfs_path
    assert actual.target_hint.target_path == r"\target\share"


@pytest.mark.parametrize(
    "dfs_path",
    [
        r"\other-server\share",  # Another server
        r"\server\other-share",  # Another share on the same server
        r"\server\dfs\link\sub",  # Longer than the requested path
        r"\server\dfs\lin",  # Partial component match
        "\\",  # No components, would match any path
        "",
    ],
)
def test_cache_referral_ignores_unrelated_dfs_path(reset_config, caplog, dfs_path):
    config = pool.ClientConfig()

    with caplog.at_level(logging.WARNING, logger=pool.__name__):
        config.cache_referral(_dfs_referral((dfs_path, r"\attacker\share")), ["server", "dfs", "link"])

    assert config._referral_cache == []
    assert r"Ignoring DFS referral for '\server\dfs\link'" in caplog.text
    for path in [r"\other-server\share\file.txt", r"\server\other-share\file.txt", r"\server\dfs\link\sub\file.txt"]:
        assert config.lookup_referral([p for p in path.split("\\") if p]) is None


def test_cache_referral_ignores_unrelated_dfs_path_in_other_entry(reset_config):
    # The DFS path of the cached entry is the one for the current target hint which can change.
    config = pool.ClientConfig()
    referral = _dfs_referral((r"\server\dfs", r"\target\share"), (r"\other-server\share", r"\attacker\share"))

    config.cache_referral(referral, ["server", "dfs"])

    assert config._referral_cache == []


def test_get_smb_tree_ignores_referral_for_other_server(reset_config, monkeypatch, mocker):
    # A server that is asked for a root referral must not be able to redirect paths for another server.
    dfs_mock = mocker.MagicMock(return_value=_dfs_referral((r"\other-server\share", r"\attacker\share")))
    register_mock = mocker.MagicMock()
    monkeypatch.setattr(pool, "dfs_request", dfs_mock)
    monkeypatch.setattr(pool.TreeConnect, "connect", mocker.MagicMock(side_effect=(BadNetworkName(), None, None)))
    monkeypatch.setattr(pool, "_get_session", register_mock)

    with pytest.raises(ObjectPathNotFound):
        pool.get_smb_tree(r"\\server\dfs\file.txt")

    assert pool.ClientConfig()._referral_cache == []

    tree, file_path = pool.get_smb_tree(r"\\other-server\share\file.txt")

    assert tree.share_name == r"\\other-server\share"
    assert file_path == "file.txt"
    assert [c.args[0] for c in register_mock.call_args_list] == ["server", "server", "other-server"]


def test_resolve_dfs_ignores_referral_for_other_server(reset_config, monkeypatch, mocker):
    dfs_mock = mocker.MagicMock(return_value=_dfs_referral((r"\other-server\share", r"\attacker\share")))
    monkeypatch.setattr(io, "dfs_request", dfs_mock)

    raw_io = mocker.MagicMock()
    raw_io.name = r"\\server\dfs\link\file.txt"
    raw_io.fd.tree_connect.is_dfs_share = True
    raw_io._SMBRawIO__kwargs = {}

    with pytest.raises(ObjectPathNotFound):
        list(io._resolve_dfs(raw_io))

    assert pool.ClientConfig()._referral_cache == []


def test_cache_referral_ignores_entry_without_dfs_path(reset_config):
    # A V1 referral entry does not contain the DFS path so cannot be checked against the path requested.
    b_share_name = "\\target\\share".encode("utf-16-le") + b"\x00\x00"
    referral = DFSReferralResponse()
    referral.unpack(struct.pack("<HHI", 0, 1, 0) + struct.pack("<HHHH", 1, 8 + len(b_share_name), 1, 0) + b_share_name)
    config = pool.ClientConfig()

    config.cache_referral(referral, ["server", "dfs"])

    assert referral["referral_entries"].get_value()[0].dfs_path is None
    assert config._referral_cache == []

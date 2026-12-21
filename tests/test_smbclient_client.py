# Copyright: (c) 2026, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

import ntpath
import os

import pytest

import smbclient
import smbclient._io as io
import smbclient._pool as pool
import smbclient.shutil


@pytest.fixture()
def default_client():
    """Sets a new default client for the test."""
    client = pool.Client()
    previous = pool.set_default_client(client)
    yield client
    pool.set_default_client(previous)


@pytest.fixture()
def connect(mocker):
    """Mocks the connection and session, returns the mocks for both classes."""

    def new_connection(*args, **kwargs):
        connection = mocker.MagicMock()
        connection.transport.connected = True
        connection.session_table = {}
        return connection

    def new_session(connection, username=None, **kwargs):
        session = mocker.MagicMock(username=username, encrypt_data=kwargs["require_encryption"])
        session.connection = connection
        session.tree_connect_table = {}
        connection.session_table[len(connection.session_table)] = session
        return session

    mocker.patch.object(pool.TreeConnect, "connect")
    return (
        mocker.patch.object(pool, "Connection", side_effect=new_connection),
        mocker.patch.object(pool, "Session", side_effect=new_session),
    )


@pytest.fixture()
def client(connect):
    with pool.Client(username="default", password="default-pass") as client:
        yield client


def _targets(connection_mock):
    return [c.args[1:3] for c in connection_mock.call_args_list]


def _credentials(session_mock):
    return [(c.kwargs["username"], c.kwargs["password"]) for c in session_mock.call_args_list]


def test_client_uses_defaults(client, connect):
    pool.get_smb_tree(r"\\server\share", client=client)

    assert _targets(connect[0]) == [("server", 445)]
    assert connect[0].call_args.args[0] == client.client_guid
    assert connect[0].call_args.kwargs == {"require_signing": True}
    assert _credentials(connect[1]) == [("default", "default-pass")]
    assert connect[1].call_args.kwargs["require_encryption"] is False
    assert connect[1].call_args.kwargs["auth_protocol"] == "negotiate"


def test_client_uses_server_settings(client, connect):
    client.add_server(
        "Server",
        port=1445,
        username="user",
        password="pass",
        encrypt=True,
        connection_timeout=5,
        auth_protocol="ntlm",
        require_signing=False,
    )

    pool.get_smb_tree(r"\\SERVER\share", client=client)
    pool.get_smb_tree(r"\\other\share", client=client)

    assert _targets(connect[0]) == [("SERVER", 1445), ("other", 445)]
    assert connect[0].call_args_list[0].kwargs == {"require_signing": False}
    client._connections["server:1445"].connect.assert_called_once_with(timeout=5)
    assert _credentials(connect[1]) == [("user", "pass"), ("default", "default-pass")]
    assert connect[1].call_args_list[0].kwargs["require_encryption"] is True
    assert connect[1].call_args_list[0].kwargs["auth_protocol"] == "ntlm"


def test_client_call_kwargs_override_server_settings(client, connect):
    client.add_server("server", port=1445, username="user", password="pass")

    pool.get_smb_tree(r"\\server\share", client=client, port=445, username="call", password="call-pass")

    assert _targets(connect[0]) == [("server", 445)]
    assert _credentials(connect[1]) == [("call", "call-pass")]


def test_client_server_username_does_not_use_default_password(client, connect):
    client.add_server("server", username="user")

    pool.get_smb_tree(r"\\server\share", client=client)

    assert _credentials(connect[1]) == [("user", None)]


def test_client_call_username_does_not_use_server_password(client, connect):
    client.add_server("server", username="user", password="pass")

    pool.get_smb_tree(r"\\server\share", client=client, username="call")

    assert _credentials(connect[1]) == [("call", "default-pass")]


def test_add_server_invalid(client):
    with pytest.raises(ValueError, match="must be a server name and not a path"):
        client.add_server(r"\\server\share")
    with pytest.raises(ValueError, match="The username must be specified"):
        client.add_server("server", password="pass")


def test_server_password_not_in_repr(client):
    client.add_server("server", username="user", password="secret")
    assert "secret" not in repr(client._get_server("server"))


def test_clients_are_isolated(client, connect, default_client):
    with pool.Client(username="other") as other:
        pool.get_smb_tree(r"\\server\share", client=client)
        pool.get_smb_tree(r"\\server\share", client=other)

        assert client._connections["server:445"] is not other._connections["server:445"]
        assert client._referral_cache is not other._referral_cache
        assert default_client._connections == {}


def test_client_close(connect):
    client = pool.Client()
    client.add_server("server", port=1445)
    with client:
        client.connect("server")
        connection = client._connections["server:1445"]
        connection.disconnect.side_effect = Exception("ignored")
        assert client in pool._OPEN_CLIENTS

    connection.disconnect.assert_called_once()
    assert client._connections == {}
    assert client not in pool._OPEN_CLIENTS

    # The settings are kept and it can be used again
    client.connect("server")
    assert _targets(connect[0]) == [("server", 1445)] * 2
    client.close()


def test_exit_closes_all_open_clients(connect):
    clients = [pool.Client(), pool.Client()]
    for c in clients:
        c.connect("server")

    pool._close_open_clients()

    assert [c._connections for c in clients] == [{}, {}]


def test_client_connect(client, connect):
    client.add_server("server", port=1445)

    session = client.connect("SERVER")

    assert client.connect("server") is session
    assert _targets(connect[0]) == [("SERVER", 1445)]
    assert _credentials(connect[1]) == [("default", "default-pass")]


def test_client_disconnect(client, connect):
    client.connect("server")
    pool.get_smb_tree(r"\\server\share", client=client, port=1445)
    client.connect("server2")
    connections = dict(client._connections)

    client.disconnect("SERVER", timeout=5)

    assert list(client._connections) == ["server2:445"]
    connections["server:445"].disconnect.assert_called_once_with(close=True, timeout=5)
    connections["server:1445"].disconnect.assert_called_once_with(close=True, timeout=5)
    connections["server2:445"].disconnect.assert_not_called()
    assert client in pool._OPEN_CLIENTS

    client.disconnect("server2")
    assert client not in pool._OPEN_CLIENTS


def test_register_session_ignores_client_settings(default_client, connect):
    # The behaviour of the legacy function should not change.
    smbclient.ClientConfig(username="default", password="default-pass", auth_protocol="ntlm")

    smbclient.register_session("server", port=1445)

    assert _targets(connect[0]) == [("server", 1445)]
    assert _credentials(connect[1]) == [(None, None)]
    assert connect[1].call_args.kwargs["auth_protocol"] == "negotiate"
    assert default_client._servers == {}

    smbclient.delete_session("server")
    assert list(default_client._connections) == ["server:1445"]
    smbclient.delete_session("server", port=1445)
    assert default_client._connections == {}


def test_set_default_client(default_client, connect):
    client = pool.Client()
    assert smbclient.set_default_client(client) is default_client
    try:
        assert smbclient.get_default_client() is client
        config = smbclient.ClientConfig(username="new")
        assert config is smbclient.ClientConfig()
        assert isinstance(config, smbclient.ClientConfig)
        assert config.username == client.username == "new"
        assert default_client.username is None

        pool.get_smb_tree(r"\\server\share")
        assert _credentials(connect[1]) == [("new", None)]
        assert default_client._connections == {}
        smbclient.reset_connection_cache()
        assert client._connections == {}
    finally:
        assert smbclient.set_default_client(default_client) is client


def test_set_default_client_invalid(default_client):
    with pytest.raises(TypeError, match="client must be a Client, not NoneType"):
        smbclient.set_default_client(None)


def test_domain_controller_uses_own_client(default_client, mocker):
    tree_mock = mocker.patch.object(pool, "get_smb_tree")
    mocker.patch.object(pool, "dfs_request")

    client = pool.Client(domain_controller="dc")

    tree_mock.assert_called_once_with(r"\\dc\IPC$", client=client)


def test_dfs_target_uses_target_server_settings(client, connect, mocker):
    client.add_server("root", port=1445, username="root-user", password="root-pass")
    client.add_server("target", port=2445)
    referral = mocker.MagicMock(dfs_path=r"\root\dfs", is_expired=False)
    referral.target_hint.target_path = r"\target\share"
    client._referral_cache = [referral]

    tree, path = pool.get_smb_tree(r"\\root\dfs\file.txt", client=client)

    assert tree.share_name == r"\\target\share"
    assert _targets(connect[0]) == [("target", 2445)]
    assert _credentials(connect[1]) == [("default", "default-pass")]


def test_raw_io_keeps_client(default_client, mocker):
    tree_mock = mocker.patch.object(io, "get_smb_tree", return_value=(mocker.MagicMock(), "file"))
    mocker.patch.object(io, "Open").return_value.connected = False

    raw = io.SMBRawIO(r"\\server\share\file")

    assert tree_mock.call_args.kwargs["client"] is default_client
    assert raw._SMBRawIO__kwargs["client"] is default_client


@pytest.mark.parametrize("func", ["scandir", "walk"])
def test_lazy_functions_keep_client(default_client, mocker, func):
    dir_mock = mocker.patch("smbclient._os.SMBDirectoryIO")
    dir_mock.return_value.__enter__.return_value.query_directory.return_value = iter([])

    gen = getattr(smbclient, func)(r"\\server\share")
    if func == "scandir":
        # The directory is not opened until the first entry is requested.
        smbclient.set_default_client(pool.Client())
    list(gen)

    assert dir_mock.call_args.kwargs["client"] is default_client


def test_dir_entry_stat_uses_connection_kwargs(client, mocker):
    stat_mock = mocker.patch("smbclient._os.lstat")
    raw = mocker.MagicMock()
    raw.name = r"\\server\share\file"
    info = mocker.MagicMock(file_attributes=0)

    kwargs = {"port": 1445, "client": client, "create_options": 1}
    smbclient.SMBDirEntry(raw, info, connection_kwargs=kwargs).stat()
    stat_mock.assert_called_once_with(raw.name, port=1445, client=client)

    stat_mock.reset_mock()
    smbclient.SMBDirEntry(raw, info, connection_cache={}).stat()
    stat_mock.assert_called_once_with(raw.name, connection_cache={})


@pytest.fixture()
def real_client(smb_real):
    """A client that has the settings for the real server, the default client cannot connect to it."""
    username, password, server, port = smb_real[:4]
    client = pool.Client()
    client.add_server(server, port=port, username=username, password=password)
    previous = pool.set_default_client(pool.Client(username="invalid", password="invalid"))
    with client:
        yield client
    assert pool.get_default_client()._connections == {}
    pool.set_default_client(previous)


def test_client_real_operations(real_client, smb_real, tmp_path):
    root = ntpath.join(smb_real[4], "client-test")
    src = ntpath.join(root, "src")
    dst = ntpath.join(root, "dst")

    smbclient.makedirs(ntpath.join(src, "sub"), client=real_client)
    try:
        with smbclient.open_file(ntpath.join(src, "sub", "file.txt"), mode="w", client=real_client) as fd:
            fd.write("content")

        with smbclient.scandir(ntpath.join(src, "sub"), client=real_client) as entries:
            assert [(e.name, e.stat().st_size) for e in entries] == [("file.txt", 7)]

        smbclient.shutil.copytree(src, dst, client=real_client)
        smbclient.shutil.copytree(src, str(tmp_path / "local"), client=real_client)
        assert (tmp_path / "local" / "sub" / "file.txt").read_text() == "content"

        walked = [(os.path.basename(p.replace("\\", "/")), d, f) for p, d, f in smbclient.walk(dst, client=real_client)]
        assert walked == [("dst", ["sub"], []), ("sub", [], ["file.txt"])]
    finally:
        smbclient.shutil.rmtree(root, client=real_client)

    assert not smbclient.path.exists(root, client=real_client)

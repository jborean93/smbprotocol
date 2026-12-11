# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

import dataclasses
import os
import threading
import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from pytest_mock import MockerFixture

from smbprotocol import Dialects
from smbprotocol.connection import (
    Ciphers,
    Connection,
    HashAlgorithms,
    NegotiateContextType,
    Request,
    SecurityMode,
    SigningAlgorithms,
    SMB2CancelRequest,
    SMB2Echo,
    SMB2EncryptionCapabilities,
    SMB2NegotiateContextRequest,
    SMB2NegotiateRequest,
    SMB2NegotiateResponse,
    SMB2NetnameNegotiateContextId,
    SMB2PreauthIntegrityCapabilities,
    SMB2SigningCapabilities,
    SMB2TransformHeader,
    SMB3NegotiateRequest,
    _UnsolicitedMessageDispatcher,
)
from smbprotocol.create_contexts import LeaseState
from smbprotocol.exceptions import (
    NtStatus,
    SMB2ErrorContextResponse,
    SMB2ErrorResponse,
    SMB2SymbolicLinkErrorResponse,
    SMBConnectionClosed,
    SMBException,
    SMBResponseException,
    StoppedOnSymlink,
    SymbolicLinkErrorFlags,
)
from smbprotocol.header import (
    Commands,
    Smb2Flags,
    SMB2HeaderRequest,
    SMB2HeaderResponse,
)
from smbprotocol.ioctl import SMB2IOCTLRequest
from smbprotocol.open import (
    Lease,
    LeaseBreakFlags,
    LeaseBreakInfo,
    OplockBreakInfo,
    RequestedOplockLevel,
    SMB2CreateRequest,
    SMB2LeaseBreakAcknowledgment,
    SMB2LeaseBreakNotification,
    SMB2LeaseBreakResponse,
    SMB2OplockBreakAcknowledgment,
    SMB2OplockBreakNotification,
    SMB2OplockBreakResponse,
)
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect


def _unsolicited_message(command: int, data: bytes, credit_response: int = 0) -> bytes:
    """Builds a message as the server sends it outside of a request, e.g. an oplock or lease break."""
    header = SMB2HeaderResponse()
    header["command"] = command
    header["credit_response"] = credit_response
    header["flags"].set_flag(Smb2Flags.SMB2_FLAGS_SERVER_TO_REDIR)
    header["message_id"] = 0xFFFFFFFFFFFFFFFF
    header["data"] = data
    return header.pack()


def _break_header(data: bytes) -> SMB2HeaderResponse:
    """Returns the header of an oplock or lease break notification as the receive thread queues it."""
    header = SMB2HeaderResponse()
    header.unpack(_unsolicited_message(Commands.SMB2_OPLOCK_BREAK, data))
    return header


def _response_header(
    command: int, message_id: int, status: int = NtStatus.STATUS_SUCCESS, data: bytes = b""
) -> SMB2HeaderResponse:
    """Builds the header of a response from the server to the request with the message id."""
    header = SMB2HeaderResponse()
    header["command"] = command
    header["status"] = status
    header["credit_response"] = 1
    header["flags"].set_flag(Smb2Flags.SMB2_FLAGS_SERVER_TO_REDIR)
    header["message_id"] = message_id
    header["data"] = data
    return header


def _request_header(command: int, message_id: int) -> SMB2HeaderRequest:
    """Builds the header of a request with the message id."""
    header = SMB2HeaderRequest()
    header["command"] = command
    header["message_id"] = message_id
    return header


def _run_receive_thread(connection: Connection) -> None:
    """
    Runs the receive thread's loop on the calling thread until the mocked transport returns no more data. The loop
    starts the dispatcher thread itself on the first unsolicited message and stops it when it exits, so this only
    waits for the dispatcher to process the messages queued.
    """
    connection._process_message_thread()
    connection._unsolicited_dispatcher.join(timeout=5)
    thread = connection._unsolicited_dispatcher._thread
    assert thread is None or not thread.is_alive()


@dataclasses.dataclass(frozen=True)
class _MockedConnection:
    """A Connection with send(), receive() and the transport mocked."""

    connection: Connection
    send: MagicMock
    receive: MagicMock
    transport: MagicMock


def _mock_connection(mocker: MockerFixture, response: SMB2HeaderResponse) -> _MockedConnection:
    """Returns a Connection with send(), receive() and the transport mocked, receive() returns the response."""
    connection = Connection(uuid.uuid4(), "server", 445, True)
    mocked = _MockedConnection(
        connection=connection,
        send=mocker.MagicMock(),
        receive=mocker.MagicMock(return_value=response),
        transport=mocker.MagicMock(),
    )
    mocker.patch.object(connection, "send", mocked.send)
    mocker.patch.object(connection, "receive", mocked.receive)
    mocker.patch.object(connection, "transport", mocked.transport)
    return mocked


def _lease_break(ack_required: bool = True, new_state: int = LeaseState.SMB2_LEASE_NONE) -> bytes:
    notification = SMB2LeaseBreakNotification()
    if ack_required:
        notification["flags"].set_flag(LeaseBreakFlags.SMB2_NOTIFY_BREAK_LEASE_FLAG_ACK_REQUIRED)
    notification["lease_key"] = b"\x11" * 16
    notification["current_lease_state"] = (
        LeaseState.SMB2_LEASE_READ_CACHING | LeaseState.SMB2_LEASE_HANDLE_CACHING | LeaseState.SMB2_LEASE_WRITE_CACHING
    )
    notification["new_lease_state"] = new_state
    return notification.pack()


def _lease_break_response() -> SMB2HeaderResponse:
    response = SMB2LeaseBreakResponse()
    response["lease_key"] = b"\x11" * 16
    return _response_header(Commands.SMB2_OPLOCK_BREAK, 1, data=response.pack())


_RWH = LeaseState.SMB2_LEASE_READ_CACHING | LeaseState.SMB2_LEASE_HANDLE_CACHING | LeaseState.SMB2_LEASE_WRITE_CACHING
_RH = LeaseState.SMB2_LEASE_READ_CACHING | LeaseState.SMB2_LEASE_HANDLE_CACHING


def _lease_open(mocker: MockerFixture, session_id: int, tree_connect_id: int) -> MagicMock:
    """Returns an Open-shaped mock granted a lease on the session and tree connect."""
    open = mocker.MagicMock()
    open.oplock_level = RequestedOplockLevel.SMB2_OPLOCK_LEVEL_LEASE
    open.tree_connect.session.session_id = session_id
    open.tree_connect.tree_connect_id = tree_connect_id
    return open


def _connection_with_lease(mocker: MockerFixture, lease_key: bytes) -> tuple[_MockedConnection, Lease, MagicMock]:
    """
    Returns a mocked Connection with an open holding an RWH lease with the key, on session 1 and tree connect 2.
    receive() returns a successful lease break response.
    """
    mocked = _mock_connection(mocker, _lease_break_response())
    lease_open = _lease_open(mocker, 1, 2)
    lease = mocked.connection._leases.add_by_key(lease_open, lease_key, _RWH)
    return mocked, lease, lease_open


def _oplock_break(new_level: int = RequestedOplockLevel.SMB2_OPLOCK_LEVEL_NONE) -> bytes:
    notification = SMB2OplockBreakNotification()
    notification["oplock_level"] = new_level
    notification["file_id"] = b"\xff" * 16
    return notification.pack()


def _oplock_break_response() -> SMB2HeaderResponse:
    response = SMB2OplockBreakResponse()
    response["file_id"] = b"\xff" * 16
    return _response_header(Commands.SMB2_OPLOCK_BREAK, 1, data=response.pack())


def _connection_with_oplock_open(mocker: MockerFixture, oplock_level: int) -> tuple[_MockedConnection, MagicMock]:
    """
    Returns a mocked Connection with one session that has an open with the file id b"\\xff" * 16 and the oplock
    level, receive() returns a successful oplock break response.
    """
    mocked = _mock_connection(mocker, _oplock_break_response())

    oplock_open = mocker.MagicMock()
    oplock_open.file_id = b"\xff" * 16
    oplock_open.oplock_level = oplock_level
    oplock_open._connected = True
    oplock_open._on_oplock_break = None
    oplock_open.tree_connect.session.session_id = 1
    oplock_open.tree_connect.tree_connect_id = 2

    session = mocker.MagicMock()
    session.open_table = {oplock_open.file_id: oplock_open}
    mocked.connection.session_table[1] = session
    return mocked, oplock_open


@pytest.fixture
def connected_session(smb_real):
    """
    Return a (connection, session) tuple that is already connected to the
    SMB server and that will disconnect at the end.
    """
    connection = Connection(uuid.uuid4(), smb_real[2], smb_real[3])
    connection.connect()
    session = Session(connection, smb_real[0], smb_real[1])
    session.connect()

    yield connection, session

    connection.disconnect(True)


class TestSMB2NegotiateRequest:
    def test_create_message(self):
        message = SMB2NegotiateRequest()
        message["security_mode"] = SecurityMode.SMB2_NEGOTIATE_SIGNING_ENABLED
        message["capabilities"] = 10
        message["client_guid"] = uuid.UUID(bytes=b"\x33" * 16)
        message["dialects"] = [Dialects.SMB_2_0_2, Dialects.SMB_2_1_0, Dialects.SMB_3_0_0, Dialects.SMB_3_0_2]
        expected = (
            b"\x24\x00"
            b"\x04\x00"
            b"\x01\x00"
            b"\x00\x00"
            b"\x0a\x00\x00\x00"
            b"\x33\x33\x33\x33\x33\x33\x33\x33"
            b"\x33\x33\x33\x33\x33\x33\x33\x33"
            b"\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x02\x02"
            b"\x10\x02"
            b"\x00\x03"
            b"\x02\x03"
        )
        actual = message.pack()
        assert len(message) == 44
        assert actual == expected

    def test_parse_message(self):
        actual = SMB2NegotiateRequest()
        data = (
            b"\x24\x00"
            b"\x04\x00"
            b"\x01\x00"
            b"\x00\x00"
            b"\x0a\x00\x00\x00"
            b"\x33\x33\x33\x33\x33\x33\x33\x33"
            b"\x33\x33\x33\x33\x33\x33\x33\x33"
            b"\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x02\x02"
            b"\x10\x02"
            b"\x00\x03"
            b"\x02\x03"
        )
        actual.unpack(data)
        assert len(actual) == 44
        assert actual["structure_size"].get_value() == 36
        assert actual["dialect_count"].get_value() == 4
        assert actual["security_mode"].get_value() == SecurityMode.SMB2_NEGOTIATE_SIGNING_ENABLED
        assert actual["reserved"].get_value() == 0
        assert actual["capabilities"].get_value() == 10
        assert actual["client_guid"].get_value() == uuid.UUID(bytes=b"\x33" * 16)
        assert actual["client_start_time"].get_value() == 0
        assert actual["dialects"].get_value() == [
            Dialects.SMB_2_0_2,
            Dialects.SMB_2_1_0,
            Dialects.SMB_3_0_0,
            Dialects.SMB_3_0_2,
        ]


class TestSMB3NegotiateRequest:
    def test_create_message(self):
        message = SMB3NegotiateRequest()
        message["security_mode"] = SecurityMode.SMB2_NEGOTIATE_SIGNING_ENABLED
        message["capabilities"] = 10
        message["client_guid"] = uuid.UUID(bytes=b"\x33" * 16)
        message["dialects"] = [
            Dialects.SMB_2_0_2,
            Dialects.SMB_2_1_0,
            Dialects.SMB_3_0_0,
            Dialects.SMB_3_0_2,
            Dialects.SMB_3_1_1,
        ]
        con_req = SMB2NegotiateContextRequest()
        con_req["context_type"] = NegotiateContextType.SMB2_ENCRYPTION_CAPABILITIES

        enc_cap = SMB2EncryptionCapabilities()
        enc_cap["ciphers"] = [Ciphers.AES_128_GCM]
        con_req["data"] = enc_cap

        netname = SMB2NegotiateContextRequest()
        netname["context_type"] = NegotiateContextType.SMB2_NETNAME_NEGOTIATE_CONTEXT_ID
        netname["data"] = SMB2NetnameNegotiateContextId()
        netname["data"]["net_name"] = "café"

        message["negotiate_context_list"] = [
            con_req,
            netname,
        ]
        expected = (
            b"\x24\x00"
            b"\x05\x00"
            b"\x01\x00"
            b"\x00\x00"
            b"\x0a\x00\x00\x00"
            b"\x33\x33\x33\x33\x33\x33\x33\x33"
            b"\x33\x33\x33\x33\x33\x33\x33\x33"
            b"\x70\x00\x00\x00"
            b"\x02\x00"
            b"\x00\x00"
            b"\x02\x02"
            b"\x10\x02"
            b"\x00\x03"
            b"\x02\x03"
            b"\x11\x03"
            b"\x00\x00"
            b"\x02\x00\x04\x00\x00\x00\x00\x00"
            b"\x01\x00\x02\x00"
            b"\x00\x00\x00\x00"
            b"\x05\x00\x08\x00\x00\x00\x00\x00"
            b"\x63\x00\x61\x00\x66\x00\xe9\x00"
        )

        actual = message.pack()
        assert len(message) == 80
        assert actual == expected

    def test_create_message_one_dialect(self):
        message = SMB3NegotiateRequest()
        message["security_mode"] = SecurityMode.SMB2_NEGOTIATE_SIGNING_ENABLED
        message["capabilities"] = 10
        message["client_guid"] = uuid.UUID(bytes=b"\x33" * 16)
        message["dialects"] = [Dialects.SMB_3_1_1]
        con_req = SMB2NegotiateContextRequest()
        con_req["context_type"] = NegotiateContextType.SMB2_ENCRYPTION_CAPABILITIES

        enc_cap = SMB2EncryptionCapabilities()
        enc_cap["ciphers"] = [Ciphers.AES_128_GCM]
        con_req["data"] = enc_cap
        message["negotiate_context_list"] = [con_req]
        expected = (
            b"\x24\x00"
            b"\x01\x00"
            b"\x01\x00"
            b"\x00\x00"
            b"\x0a\x00\x00\x00"
            b"\x33\x33\x33\x33\x33\x33\x33\x33"
            b"\x33\x33\x33\x33\x33\x33\x33\x33"
            b"\x68\x00\x00\x00"
            b"\x01\x00"
            b"\x00\x00"
            b"\x11\x03"
            b"\x00\x00"
            b"\x02\x00\x04\x00\x00\x00\x00\x00"
            b"\x01\x00\x02\x00"
            b"\x00\x00\x00\x00"
        )
        actual = message.pack()
        assert len(message) == 56
        assert actual == expected

    def test_parse_message(self):
        actual = SMB3NegotiateRequest()
        data = (
            b"\x24\x00"
            b"\x05\x00"
            b"\x01\x00"
            b"\x00\x00"
            b"\x0a\x00\x00\x00"
            b"\x33\x33\x33\x33\x33\x33\x33\x33"
            b"\x33\x33\x33\x33\x33\x33\x33\x33"
            b"\x70\x00\x00\x00"
            b"\x02\x00"
            b"\x00\x00"
            b"\x02\x02"
            b"\x10\x02"
            b"\x00\x03"
            b"\x02\x03"
            b"\x11\x03"
            b"\x00\x00"
            b"\x02\x00\x04\x00\x00\x00\x00\x00"
            b"\x01\x00\x02\x00"
            b"\x00\x00\x00\x00"
            b"\x05\x00\x08\x00\x00\x00\x00\x00"
            b"\x63\x00\x61\x00\x66\x00\xe9\x00"
        )

        actual.unpack(data)
        assert len(actual) == 76
        assert actual["structure_size"].get_value() == 36
        assert actual["dialect_count"].get_value() == 5
        assert actual["security_mode"].get_value() == SecurityMode.SMB2_NEGOTIATE_SIGNING_ENABLED
        assert actual["reserved"].get_value() == 0
        assert actual["capabilities"].get_value() == 10
        assert actual["client_guid"].get_value() == uuid.UUID(bytes=b"\x33" * 16)
        assert actual["negotiate_context_offset"].get_value() == 112
        assert actual["negotiate_context_count"].get_value() == 2
        assert actual["reserved2"].get_value() == 0
        assert actual["dialects"].get_value() == [
            Dialects.SMB_2_0_2,
            Dialects.SMB_2_1_0,
            Dialects.SMB_3_0_0,
            Dialects.SMB_3_0_2,
            Dialects.SMB_3_1_1,
        ]
        assert actual["padding"].get_value() == b"\x00\x00"

        assert len(actual["negotiate_context_list"].get_value()) == 2
        neg_con = actual["negotiate_context_list"][0]
        assert isinstance(neg_con, SMB2NegotiateContextRequest)
        assert len(neg_con) == 12
        assert neg_con["context_type"].get_value() == NegotiateContextType.SMB2_ENCRYPTION_CAPABILITIES
        assert neg_con["data_length"].get_value() == 4
        assert neg_con["reserved"].get_value() == 0
        assert isinstance(neg_con["data"].get_value(), SMB2EncryptionCapabilities)
        assert neg_con["data"]["cipher_count"].get_value() == 1
        assert neg_con["data"]["ciphers"].get_value() == [Ciphers.AES_128_GCM]

        net_name = actual["negotiate_context_list"][1]
        assert isinstance(net_name, SMB2NegotiateContextRequest)
        assert len(net_name) == 16
        assert net_name["context_type"].get_value() == NegotiateContextType.SMB2_NETNAME_NEGOTIATE_CONTEXT_ID
        assert net_name["data_length"].get_value() == 8
        assert net_name["reserved"].get_value() == 0
        assert isinstance(net_name["data"].get_value(), SMB2NetnameNegotiateContextId)
        assert net_name["data"]["net_name"].get_value() == "café"

    def test_create_message_with_context_no_padding(self):
        message = SMB3NegotiateRequest()
        message["security_mode"] = SecurityMode.SMB2_NEGOTIATE_SIGNING_REQUIRED
        message["capabilities"] = 69
        message["client_guid"] = uuid.UUID(bytes=b"\x33" * 16)
        message["dialects"] = [Dialects.SMB_3_1_1]

        preauth_req = SMB2NegotiateContextRequest()
        preauth_req["context_type"] = NegotiateContextType.SMB2_PREAUTH_INTEGRITY_CAPABILITIES
        preauth = SMB2PreauthIntegrityCapabilities()
        preauth["hash_algorithms"] = [HashAlgorithms.SHA_512]
        preauth["salt"] = b"\x11" * 32
        preauth_req["data"] = preauth

        enc_cap_req = SMB2NegotiateContextRequest()
        enc_cap_req["context_type"] = NegotiateContextType.SMB2_ENCRYPTION_CAPABILITIES
        enc_cap = SMB2EncryptionCapabilities()
        enc_cap["ciphers"] = [Ciphers.AES_128_GCM, Ciphers.AES_128_CCM]
        enc_cap_req["data"] = enc_cap

        netname_req = SMB2NegotiateContextRequest()
        netname_req["context_type"] = NegotiateContextType.SMB2_NETNAME_NEGOTIATE_CONTEXT_ID
        netname = SMB2NetnameNegotiateContextId()
        netname["net_name"] = "testing1"  # Length is specific to test no padding needed
        netname_req["data"] = netname

        signing_req = SMB2NegotiateContextRequest()
        signing_req["context_type"] = NegotiateContextType.SMB2_SIGNING_CAPABILITIES
        signing = SMB2SigningCapabilities()
        signing["signing_algorithms"] = [
            SigningAlgorithms.AES_GMAC,
            SigningAlgorithms.AES_CMAC,
            SigningAlgorithms.HMAC_SHA256,
        ]
        signing_req["data"] = signing

        message["negotiate_context_list"] = [preauth_req, enc_cap_req, netname_req, signing_req]

        expected = (
            b"\x24\x00"
            b"\x01\x00"
            b"\x02\x00"
            b"\x00\x00"
            b"\x45\x00\x00\x00"
            b"\x33\x33\x33\x33\x33\x33\x33\x33"
            b"\x33\x33\x33\x33\x33\x33\x33\x33"
            b"\x68\x00\x00\x00"
            b"\x04\x00"
            b"\x00\x00"
            b"\x11\x03"
            b"\x00\x00"
            b"\x01\x00\x26\x00\x00\x00\x00\x00"
            b"\x01\x00\x20\x00\x01\x00\x11\x11"
            b"\x11\x11\x11\x11\x11\x11\x11\x11"
            b"\x11\x11\x11\x11\x11\x11\x11\x11"
            b"\x11\x11\x11\x11\x11\x11\x11\x11"
            b"\x11\x11\x11\x11\x11\x11\x00\x00"
            b"\x02\x00\x06\x00\x00\x00\x00\x00"
            b"\x02\x00\x02\x00\x01\x00\x00\x00"
            b"\x05\x00\x10\x00\x00\x00\x00\x00"
            b"\x74\x00\x65\x00\x73\x00\x74\x00"
            b"\x69\x00\x6e\x00\x67\x00\x31\x00"
            b"\x08\x00\x08\x00\x00\x00\x00\x00"
            b"\x03\x00\x02\x00\x01\x00\x00\x00"
        )
        actual = message.pack()
        assert len(message) == 144
        assert actual == expected

    def test_parse_message_with_context_no_padding(self):
        actual = SMB3NegotiateRequest()
        data = (
            b"\x24\x00"
            b"\x01\x00"
            b"\x02\x00"
            b"\x00\x00"
            b"\x45\x00\x00\x00"
            b"\x33\x33\x33\x33\x33\x33\x33\x33"
            b"\x33\x33\x33\x33\x33\x33\x33\x33"
            b"\x68\x00\x00\x00"
            b"\x04\x00"
            b"\x00\x00"
            b"\x11\x03"
            b"\x00\x00"
            b"\x01\x00\x26\x00\x00\x00\x00\x00"
            b"\x01\x00\x20\x00\x01\x00\x11\x11"
            b"\x11\x11\x11\x11\x11\x11\x11\x11"
            b"\x11\x11\x11\x11\x11\x11\x11\x11"
            b"\x11\x11\x11\x11\x11\x11\x11\x11"
            b"\x11\x11\x11\x11\x11\x11\x00\x00"
            b"\x02\x00\x06\x00\x00\x00\x00\x00"
            b"\x02\x00\x02\x00\x01\x00\x00\x00"
            b"\x05\x00\x10\x00\x00\x00\x00\x00"
            b"\x74\x00\x65\x00\x73\x00\x74\x00"
            b"\x69\x00\x6e\x00\x67\x00\x31\x00"
            b"\x08\x00\x08\x00\x00\x00\x00\x00"
            b"\x03\x00\x02\x00\x01\x00\x00\x00"
        )
        actual.unpack(data)
        assert len(actual) == 140
        assert actual["structure_size"].get_value() == 36
        assert actual["dialect_count"].get_value() == 1
        assert actual["security_mode"].get_value() == SecurityMode.SMB2_NEGOTIATE_SIGNING_REQUIRED
        assert actual["reserved"].get_value() == 0
        assert actual["capabilities"].get_value() == 69
        assert actual["client_guid"].get_value() == uuid.UUID(bytes=b"\x33" * 16)
        assert actual["negotiate_context_offset"].get_value() == 104
        assert actual["negotiate_context_count"].get_value() == 4
        assert actual["reserved2"].get_value() == 0
        assert actual["dialects"].get_value() == [
            Dialects.SMB_3_1_1,
        ]
        assert actual["padding"].get_value() == b"\x00\x00"

        assert len(actual["negotiate_context_list"].get_value()) == 4

        preauth = actual["negotiate_context_list"][0]
        assert isinstance(preauth, SMB2NegotiateContextRequest)
        assert len(preauth) == 46
        assert preauth["context_type"].get_value() == NegotiateContextType.SMB2_PREAUTH_INTEGRITY_CAPABILITIES
        assert preauth["data_length"].get_value() == 38
        assert preauth["reserved"].get_value() == 0
        assert isinstance(preauth["data"].get_value(), SMB2PreauthIntegrityCapabilities)
        assert preauth["data"]["hash_algorithm_count"].get_value() == 1
        assert preauth["data"]["salt_length"].get_value() == 32
        assert preauth["data"]["hash_algorithms"].get_value() == [HashAlgorithms.SHA_512]
        assert preauth["data"]["salt"].get_value() == b"\x11" * 32

        enc_cap = actual["negotiate_context_list"][1]
        assert isinstance(enc_cap, SMB2NegotiateContextRequest)
        assert len(enc_cap) == 14
        assert enc_cap["context_type"].get_value() == NegotiateContextType.SMB2_ENCRYPTION_CAPABILITIES
        assert enc_cap["data_length"].get_value() == 6
        assert enc_cap["reserved"].get_value() == 0
        assert isinstance(enc_cap["data"].get_value(), SMB2EncryptionCapabilities)
        assert enc_cap["data"]["cipher_count"].get_value() == 2
        assert enc_cap["data"]["ciphers"].get_value() == [Ciphers.AES_128_GCM, Ciphers.AES_128_CCM]

        netname = actual["negotiate_context_list"][2]
        assert isinstance(netname, SMB2NegotiateContextRequest)
        assert len(netname) == 24
        assert netname["context_type"].get_value() == NegotiateContextType.SMB2_NETNAME_NEGOTIATE_CONTEXT_ID
        assert netname["data_length"].get_value() == 16
        assert netname["reserved"].get_value() == 0
        assert isinstance(netname["data"].get_value(), SMB2NetnameNegotiateContextId)
        assert netname["data"]["net_name"].get_value() == "testing1"

        signing = actual["negotiate_context_list"][3]
        assert isinstance(signing, SMB2NegotiateContextRequest)
        assert len(signing) == 16
        assert signing["context_type"].get_value() == NegotiateContextType.SMB2_SIGNING_CAPABILITIES
        assert signing["data_length"].get_value() == 8
        assert signing["reserved"].get_value() == 0
        assert isinstance(signing["data"].get_value(), SMB2SigningCapabilities)
        assert signing["data"]["signing_algorithm_count"].get_value() == 3
        assert signing["data"]["signing_algorithms"].get_value() == [
            SigningAlgorithms.AES_GMAC,
            SigningAlgorithms.AES_CMAC,
            SigningAlgorithms.HMAC_SHA256,
        ]


class TestSMB2NegotiateContextRequest:
    def test_create_message(self):
        message = SMB2NegotiateContextRequest()
        message["context_type"] = NegotiateContextType.SMB2_ENCRYPTION_CAPABILITIES

        enc_cap = SMB2EncryptionCapabilities()
        enc_cap["ciphers"] = [Ciphers.AES_128_GCM]
        message["data"] = enc_cap
        expected = b"\x02\x00" b"\x04\x00" b"\x00\x00\x00\x00" b"\x01\x00" b"\x02\x00" b"\x00\x00\x00\x00"
        actual = message.pack()
        assert len(message) == 16
        assert actual == expected

    def test_parse_message(self):
        actual = SMB2NegotiateContextRequest()
        data = b"\x02\x00" b"\x04\x00" b"\x00\x00\x00\x00" b"\x01\x00" b"\x02\x00"
        actual.unpack(data)
        assert len(actual) == 12
        assert actual["context_type"].get_value() == NegotiateContextType.SMB2_ENCRYPTION_CAPABILITIES
        assert actual["data_length"].get_value() == 4
        assert actual["reserved"].get_value() == 0
        assert isinstance(actual["data"].get_value(), SMB2EncryptionCapabilities)
        assert actual["data"]["cipher_count"].get_value() == 1
        assert actual["data"]["ciphers"].get_value() == [Ciphers.AES_128_GCM]

    def test_parse_message_invalid_context_type(self):
        actual = SMB2NegotiateContextRequest()
        data = b"\xff\xff" b"\x04\x00" b"\x00\x00\x00\x00" b"\x01\x00" b"\x02\x00"
        with pytest.raises(Exception) as exc:
            actual.unpack(data)
        assert (
            str(exc.value) == "Enum value 65535 does not exist in enum type "
            "<class 'smbprotocol.connection."
            "NegotiateContextType'>"
        )


class TestSMB2PreauthIntegrityCapabilities:
    def test_create_message(self):
        message = SMB2PreauthIntegrityCapabilities()
        message["hash_algorithms"] = [HashAlgorithms.SHA_512]
        message["salt"] = b"\x01" * 16
        expected = (
            b"\x01\x00" b"\x10\x00" b"\x01\x00" b"\x01\x01\x01\x01\x01\x01\x01\x01" b"\x01\x01\x01\x01\x01\x01\x01\x01"
        )
        actual = message.pack()
        assert len(message) == 22
        assert actual == expected

    def test_parse_message(self):
        actual = SMB2PreauthIntegrityCapabilities()
        data = (
            b"\x01\x00" b"\x10\x00" b"\x01\x00" b"\x01\x01\x01\x01\x01\x01\x01\x01" b"\x01\x01\x01\x01\x01\x01\x01\x01"
        )
        actual.unpack(data)
        assert len(actual) == 22
        assert actual["hash_algorithm_count"].get_value() == 1
        assert actual["salt_length"].get_value() == 16
        assert actual["hash_algorithms"].get_value() == [HashAlgorithms.SHA_512]
        assert actual["salt"].get_value() == b"\x01" * 16


class TestSMB2EncryptionCapabilities:
    def test_create_message(self):
        message = SMB2EncryptionCapabilities()
        message["ciphers"] = [Ciphers.AES_128_CCM, Ciphers.AES_128_GCM]
        expected = b"\x02\x00" b"\x01\x00" b"\x02\x00"
        actual = message.pack()
        assert len(message) == 6
        assert actual == expected

    def test_parse_message(self):
        actual = SMB2EncryptionCapabilities()
        data = b"\x02\x00" b"\x01\x00" b"\x02\x00"
        actual.unpack(data)
        assert len(actual) == 6
        assert actual["cipher_count"].get_value() == 2
        assert actual["ciphers"].get_value() == [Ciphers.AES_128_CCM, Ciphers.AES_128_GCM]


class TestSMB2NetnameNegotiateContextId:
    def test_create_message(self):
        message = SMB2NetnameNegotiateContextId()
        message["net_name"] = "hostname"
        expected = b"\x68\x00\x6f\x00\x73\x00\x74\x00" b"\x6e\x00\x61\x00\x6d\x00\x65\x00"
        actual = message.pack()
        assert len(message) == 16
        assert actual == expected

    def test_parse_message(self):
        actual = SMB2NetnameNegotiateContextId()
        data = b"\x68\x00\x6f\x00\x73\x00\x74\x00" b"\x6e\x00\x61\x00\x6d\x00\x65\x00"
        actual.unpack(data)
        assert len(actual) == 16
        assert actual["net_name"].get_value() == "hostname"


class TestSMB2SigningCapabilities:
    def test_create_message(self):
        message = SMB2SigningCapabilities()
        message["signing_algorithms"] = [
            SigningAlgorithms.AES_GMAC,
            SigningAlgorithms.AES_CMAC,
            SigningAlgorithms.HMAC_SHA256,
        ]
        expected = b"\x03\x00" b"\x02\x00" b"\x01\x00" b"\x00\x00"
        actual = message.pack()
        assert len(message) == 8
        assert actual == expected

    def test_parse_message(self):
        actual = SMB2SigningCapabilities()
        data = b"\x03\x00" b"\x02\x00" b"\x01\x00" b"\x00\x00"
        actual.unpack(data)
        assert len(actual) == 8
        assert actual["signing_algorithms"].get_value() == [
            SigningAlgorithms.AES_GMAC,
            SigningAlgorithms.AES_CMAC,
            SigningAlgorithms.HMAC_SHA256,
        ]


class TestSMB2NegotiateResponse:
    def test_create_message(self):
        message = SMB2NegotiateResponse()
        message["security_mode"] = SecurityMode.SMB2_NEGOTIATE_SIGNING_ENABLED
        message["dialect_revision"] = Dialects.SMB_3_0_2
        message["server_guid"] = uuid.UUID(bytes=b"\x11" * 16)
        message["capabilities"] = 39
        message["max_transact_size"] = 8388608
        message["max_read_size"] = 8388608
        message["max_write_size"] = 8388608
        message["system_time"] = datetime(year=2017, month=11, day=15, hour=11, minute=32, second=12, microsecond=1616)
        message["server_start_time"] = datetime(
            year=2017, month=11, day=15, hour=11, minute=27, second=26, microsecond=349606
        )
        message["buffer"] = b"\x01\x02\x03\x04\x05\x06\x07\x08" b"\x09\x10"

        expected = (
            b"\x41\x00"
            b"\x01\x00"
            b"\x02\x03"
            b"\x00\x00"
            b"\x11\x11\x11\x11\x11\x11\x11\x11"
            b"\x11\x11\x11\x11\x11\x11\x11\x11"
            b"\x27\x00\x00\x00"
            b"\x00\x00\x80\x00"
            b"\x00\x00\x80\x00"
            b"\x00\x00\x80\x00"
            b"\x20\xc5\x0d\x61\x05\x5e\xd3\x01"
            b"\x7c\xbb\xca\xb6\x04\x5e\xd3\x01"
            b"\x80\x00"
            b"\x0a\x00"
            b"\x00\x00\x00\x00"
            b"\x01\x02\x03\x04\x05\x06\x07\x08"
            b"\x09\x10"
        )
        actual = message.pack()
        assert len(message) == 74
        assert actual == expected

    def test_create_message_3_1_1(self):
        message = SMB2NegotiateResponse()
        message["security_mode"] = SecurityMode.SMB2_NEGOTIATE_SIGNING_ENABLED
        message["dialect_revision"] = Dialects.SMB_3_1_1
        message["server_guid"] = uuid.UUID(bytes=b"\x11" * 16)
        message["capabilities"] = 39
        message["max_transact_size"] = 8388608
        message["max_read_size"] = 8388608
        message["max_write_size"] = 8388608
        message["system_time"] = datetime(year=2017, month=11, day=15, hour=11, minute=32, second=12, microsecond=1616)
        message["server_start_time"] = datetime(
            year=2017, month=11, day=15, hour=11, minute=27, second=26, microsecond=349606
        )
        message["buffer"] = b"\x01\x02\x03\x04\x05\x06\x07\x08" b"\x09\x10"

        int_cap = SMB2PreauthIntegrityCapabilities()
        int_cap["hash_algorithms"] = [HashAlgorithms.SHA_512]
        int_cap["salt"] = b"\x22" * 32

        negotiate_context = SMB2NegotiateContextRequest()
        negotiate_context["context_type"] = NegotiateContextType.SMB2_PREAUTH_INTEGRITY_CAPABILITIES
        negotiate_context["data"] = int_cap

        message["negotiate_context_list"] = [negotiate_context]
        expected = (
            b"\x41\x00"
            b"\x01\x00"
            b"\x11\x03"
            b"\x01\x00"
            b"\x11\x11\x11\x11\x11\x11\x11\x11"
            b"\x11\x11\x11\x11\x11\x11\x11\x11"
            b"\x27\x00\x00\x00"
            b"\x00\x00\x80\x00"
            b"\x00\x00\x80\x00"
            b"\x00\x00\x80\x00"
            b"\x20\xc5\x0d\x61\x05\x5e\xd3\x01"
            b"\x7c\xbb\xca\xb6\x04\x5e\xd3\x01"
            b"\x80\x00"
            b"\x0a\x00"
            b"\x90\x00\x00\x00"
            b"\x01\x02\x03\x04\x05\x06\x07\x08"
            b"\x09\x10"
            b"\x00\x00\x00\x00\x00\x00"
            b"\x01\x00\x26\x00\x00\x00\x00\x00"
            b"\x01\x00\x20\x00\x01\x00\x22\x22"
            b"\x22\x22\x22\x22\x22\x22\x22\x22"
            b"\x22\x22\x22\x22\x22\x22\x22\x22"
            b"\x22\x22\x22\x22\x22\x22\x22\x22"
            b"\x22\x22\x22\x22\x22\x22"
            b"\x00\x00"
        )
        actual = message.pack()
        assert len(message) == 128
        assert actual == expected

    def test_parse_message(self):
        actual = SMB2NegotiateResponse()
        data = (
            b"\x41\x00"
            b"\x01\x00"
            b"\x02\x03"
            b"\x00\x00"
            b"\x11\x11\x11\x11\x11\x11\x11\x11"
            b"\x11\x11\x11\x11\x11\x11\x11\x11"
            b"\x67\x00\x00\x00"
            b"\x00\x00\x80\x00"
            b"\x00\x00\x80\x00"
            b"\x00\x00\x80\x00"
            b"\x14\x85\x12\x8b\xc2\x5e\xd3\x01"
            b"\x04\x88\x4d\x21\xc2\x5e\xd3\x01"
            b"\x80\x00"
            b"\x78\x00"
            b"\x00\x00\x00\x00"
            b"\x60\x76\x06\x06\x2b\x06\x01\x05"
            b"\x05\x02\xa0\x6c\x30\x6a\xa0\x3c"
            b"\x30\x3a\x06\x0a\x2b\x06\x01\x04"
            b"\x01\x82\x37\x02\x02\x1e\x06\x09"
            b"\x2a\x86\x48\x82\xf7\x12\x01\x02"
            b"\x02\x06\x09\x2a\x86\x48\x86\xf7"
            b"\x12\x01\x02\x02\x06\x0a\x2a\x86"
            b"\x48\x86\xf7\x12\x01\x02\x02\x03"
            b"\x06\x0a\x2b\x06\x01\x04\x01\x82"
            b"\x37\x02\x02\x0a\xa3\x2a\x30\x28"
            b"\xa0\x26\x1b\x24\x6e\x6f\x74\x5f"
            b"\x64\x65\x66\x69\x6e\x65\x64\x5f"
            b"\x69\x6e\x5f\x52\x46\x43\x34\x31"
            b"\x37\x38\x40\x70\x6c\x65\x61\x73"
            b"\x65\x5f\x69\x67\x6e\x6f\x72\x65"
        )
        actual.unpack(data)

        assert len(actual) == 184
        assert actual["structure_size"].get_value() == 65

        assert actual["security_mode"].get_value() == SecurityMode.SMB2_NEGOTIATE_SIGNING_ENABLED
        assert actual["dialect_revision"].get_value() == Dialects.SMB_3_0_2
        assert actual["negotiate_context_count"].get_value() == 0
        assert actual["server_guid"].get_value() == uuid.UUID(bytes=b"\x11" * 16)
        assert actual["capabilities"].get_value() == 103
        assert actual["max_transact_size"].get_value() == 8388608
        assert actual["max_read_size"].get_value() == 8388608
        assert actual["max_write_size"].get_value() == 8388608
        assert actual["system_time"].get_value() == datetime(
            year=2017,
            month=11,
            day=16,
            hour=10,
            minute=6,
            second=17,
            microsecond=378946,
            tzinfo=timezone.utc,
        )
        assert actual["server_start_time"].get_value() == datetime(
            year=2017,
            month=11,
            day=16,
            hour=10,
            minute=3,
            second=19,
            microsecond=927194,
            tzinfo=timezone.utc,
        )
        assert actual["security_buffer_offset"].get_value() == 128
        assert actual["security_buffer_length"].get_value() == 120
        assert actual["negotiate_context_offset"].get_value() == 0
        assert isinstance(actual["buffer"].get_value(), bytes)
        assert len(actual["buffer"]) == 120
        assert actual["padding"].get_value() == b""
        assert actual["negotiate_context_list"].get_value() == []

    def test_parse_message_3_1_1(self):
        actual = SMB2NegotiateResponse()
        data = (
            b"\x41\x00"
            b"\x01\x00"
            b"\x11\x03"
            b"\x01\x00"
            b"\x11\x11\x11\x11\x11\x11\x11\x11"
            b"\x11\x11\x11\x11\x11\x11\x11\x11"
            b"\x27\x00\x00\x00"
            b"\x00\x00\x80\x00"
            b"\x00\x00\x80\x00"
            b"\x00\x00\x80\x00"
            b"\x24\xc5\x0d\x61\x05\x5e\xd3\x01"
            b"\x7f\xbb\xca\xb6\x04\x5e\xd3\x01"
            b"\x80\x00"
            b"\x78\x00"
            b"\xf8\x00\x00\x00"
            b"\x60\x76\x06\x06\x2b\x06\x01\x05"
            b"\x05\x02\xa0\x6c\x30\x6a\xa0\x3c"
            b"\x30\x3a\x06\x0a\x2b\x06\x01\x04"
            b"\x01\x82\x37\x02\x02\x1e\x06\x09"
            b"\x2a\x86\x48\x82\xf7\x12\x01\x02"
            b"\x02\x06\x09\x2a\x86\x48\x86\xf7"
            b"\x12\x01\x02\x02\x06\x0a\x2a\x86"
            b"\x48\x86\xf7\x12\x01\x02\x02\x03"
            b"\x06\x0a\x2b\x06\x01\x04\x01\x82"
            b"\x37\x02\x02\x0a\xa3\x2a\x30\x28"
            b"\xa0\x26\x1b\x24\x6e\x6f\x74\x5f"
            b"\x64\x65\x66\x69\x6e\x65\x64\x5f"
            b"\x69\x6e\x5f\x52\x46\x43\x34\x31"
            b"\x37\x38\x40\x70\x6c\x65\x61\x73"
            b"\x65\x5f\x69\x67\x6e\x6f\x72\x65"
            b""
            b"\x01\x00\x26\x00\x00\x00\x00\x00"
            b"\x01\x00\x20\x00\x01\x00\x22\x22"
            b"\x22\x22\x22\x22\x22\x22\x22\x22"
            b"\x22\x22\x22\x22\x22\x22\x22\x22"
            b"\x22\x22\x22\x22\x22\x22\x22\x22"
            b"\x22\x22\x22\x22\x22\x22"
        )
        actual.unpack(data)

        assert len(actual) == 230
        assert actual["structure_size"].get_value() == 65

        assert actual["security_mode"].get_value() == SecurityMode.SMB2_NEGOTIATE_SIGNING_ENABLED
        assert actual["dialect_revision"].get_value() == Dialects.SMB_3_1_1
        assert actual["negotiate_context_count"].get_value() == 1
        assert actual["server_guid"].get_value() == uuid.UUID(bytes=b"\x11" * 16)
        assert actual["capabilities"].get_value() == 39
        assert actual["max_transact_size"].get_value() == 8388608
        assert actual["max_read_size"].get_value() == 8388608
        assert actual["max_write_size"].get_value() == 8388608
        assert actual["system_time"].get_value() == datetime(
            year=2017,
            month=11,
            day=15,
            hour=11,
            minute=32,
            second=12,
            microsecond=1616,
            tzinfo=timezone.utc,
        )
        assert actual["server_start_time"].get_value() == datetime(
            year=2017,
            month=11,
            day=15,
            hour=11,
            minute=27,
            second=26,
            microsecond=349606,
            tzinfo=timezone.utc,
        )
        assert actual["security_buffer_offset"].get_value() == 128
        assert actual["security_buffer_length"].get_value() == 120
        assert actual["negotiate_context_offset"].get_value() == 248
        assert isinstance(actual["buffer"].get_value(), bytes)
        assert len(actual["buffer"]) == 120
        assert actual["padding"].get_value() == b""

        assert isinstance(actual["negotiate_context_list"].get_value(), list)
        assert len(actual["negotiate_context_list"].get_value()) == 1

        neg_context = actual["negotiate_context_list"].get_value()[0]
        assert isinstance(neg_context, SMB2NegotiateContextRequest)
        assert neg_context["context_type"].get_value() == NegotiateContextType.SMB2_PREAUTH_INTEGRITY_CAPABILITIES
        assert neg_context["data_length"].get_value() == 38
        assert neg_context["reserved"].get_value() == 0

        preauth_cap = neg_context["data"]
        assert preauth_cap["hash_algorithm_count"].get_value() == 1
        assert preauth_cap["salt_length"].get_value() == 32
        assert preauth_cap["hash_algorithms"].get_value() == [HashAlgorithms.SHA_512]
        assert preauth_cap["salt"].get_value() == b"\x22" * 32


class TestSMB2Echo:
    def test_create_message(self):
        message = SMB2Echo()
        expected = b"\x04\x00" b"\x00\x00"
        actual = message.pack()
        assert len(message) == 4
        assert actual == expected

    def test_parse_message(self):
        actual = SMB2Echo()
        data = b"\x04\x00" b"\x00\x00"
        data = actual.unpack(data)
        assert len(actual) == 4
        assert data == b""
        assert actual["structure_size"].get_value() == 4
        assert actual["reserved"].get_value() == 0


class TestSMB2CancelRequest:
    DATA = b"\x04\x00" b"\x00\x00"

    def test_create_message(self):
        message = SMB2CancelRequest()
        actual = message.pack()
        assert len(message) == 4
        assert actual == self.DATA

    def test_parse_message(self):
        actual = SMB2CancelRequest()
        assert actual.unpack(self.DATA) == b""
        assert len(actual) == 4
        assert actual["structure_size"].get_value() == 4
        assert actual["reserved"].get_value() == 0


class TestSMB2TransformHeader:
    def test_create_message(self):
        message = SMB2TransformHeader()
        message["nonce"] = b"\xff" * 16
        message["original_message_size"] = 4
        message["session_id"] = 1
        message["data"] = b"\x01\x02\x03\x04"
        expected = (
            b"\xfd\x53\x4d\x42"
            b"\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\xff\xff\xff\xff\xff\xff\xff\xff"
            b"\xff\xff\xff\xff\xff\xff\xff\xff"
            b"\x04\x00\x00\x00"
            b"\x00\x00"
            b"\x01\x00"
            b"\x01\x00\x00\x00\x00\x00\x00\x00"
            b"\x01\x02\x03\x04"
        )
        actual = message.pack()
        assert len(message) == 56
        assert actual == expected

    def test_parse_message(self):
        actual = SMB2TransformHeader()
        data = (
            b"\xfd\x53\x4d\x42"
            b"\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\xff\xff\xff\xff\xff\xff\xff\xff"
            b"\xff\xff\xff\xff\xff\xff\xff\xff"
            b"\x04\x00\x00\x00"
            b"\x00\x00"
            b"\x01\x00"
            b"\x01\x00\x00\x00\x00\x00\x00\x00"
            b"\x01\x02\x03\x04"
        )
        actual.unpack(data)
        assert len(actual) == 56
        assert actual["protocol_id"].get_value() == b"\xfd\x53\x4d\x42"
        assert actual["signature"].get_value() == b"\x00" * 16
        assert actual["nonce"].get_value() == b"\xff" * 16
        assert actual["original_message_size"].get_value() == 4
        assert actual["reserved"].get_value() == 0
        assert actual["flags"].get_value() == 1
        assert actual["session_id"].get_value() == 1
        assert actual["data"].get_value() == b"\x01\x02\x03\x04"


class TestUnsolicitedMessageDispatcher:
    def test_no_thread_without_message(self) -> None:
        dispatcher = _UnsolicitedMessageDispatcher("test", lambda header: None)
        dispatcher.stop()
        dispatcher.join(timeout=5)

        assert dispatcher._thread is None

    def test_thread_started_once(self, mocker: MockerFixture) -> None:
        mock_thread = mocker.patch("smbprotocol.connection.threading.Thread")
        dispatcher = _UnsolicitedMessageDispatcher("test", lambda header: None)
        dispatcher.put(_break_header(_lease_break()))
        dispatcher.put(_break_header(_oplock_break()))

        mock_thread.assert_called_once_with(target=dispatcher._run, name="test", daemon=True)
        assert mock_thread.return_value.start.call_count == 1

    def test_processed_in_order_after_failure(self, caplog: pytest.LogCaptureFixture) -> None:
        processed: list[SMB2HeaderResponse] = []

        def process(header: SMB2HeaderResponse) -> None:
            processed.append(header)
            if len(processed) == 1:
                raise Exception("test")

        first = _break_header(_lease_break())
        second = _break_header(_oplock_break())
        dispatcher = _UnsolicitedMessageDispatcher("test", process)
        dispatcher.put(first)
        dispatcher.put(second)
        dispatcher.stop()
        dispatcher.join(timeout=5)

        # A failure on the first message doesn't stop the thread from processing the second one.
        assert processed == [first, second]
        assert dispatcher._thread is not None
        assert not dispatcher._thread.is_alive()
        assert "Failed to process unsolicited message from the server" in caplog.text

    def test_join_from_own_thread(self, caplog: pytest.LogCaptureFixture) -> None:
        # E.g. a message processed on the thread leads to Connection.disconnect().
        joined = threading.Event()

        def process(header: SMB2HeaderResponse) -> None:
            dispatcher.join(timeout=5)
            joined.set()

        dispatcher = _UnsolicitedMessageDispatcher("test", process)
        dispatcher.put(_break_header(_lease_break()))
        dispatcher.stop()
        dispatcher.join(timeout=5)

        assert joined.is_set()
        assert "Failed to process unsolicited message from the server" not in caplog.text


class TestConnection:
    def test_dialect_2_0_2(self, smb_real):
        connection = Connection(uuid.uuid4(), smb_real[2], smb_real[3])
        connection.connect(Dialects.SMB_2_0_2)
        try:
            assert connection.dialect == Dialects.SMB_2_0_2
            assert connection.negotiated_dialects == [Dialects.SMB_2_0_2]
            assert connection.gss_negotiate_token is not None
            assert len(connection.preauth_integrity_hash_value) == 2
            assert len(connection.salt) == 32
            assert connection.sequence_window["low"] == 1
            assert connection.sequence_window["high"] == 2
            assert connection.client_security_mode == SecurityMode.SMB2_NEGOTIATE_SIGNING_REQUIRED
            assert not connection.supports_encryption
            assert connection.require_signing
        finally:
            connection.disconnect()

    def test_dialect_2_1_0(self, smb_real):
        connection = Connection(uuid.uuid4(), smb_real[2], smb_real[3])
        connection.connect(Dialects.SMB_2_1_0)
        try:
            assert connection.dialect == Dialects.SMB_2_1_0
            assert connection.negotiated_dialects == [Dialects.SMB_2_1_0]
            assert connection.gss_negotiate_token is not None
            assert len(connection.preauth_integrity_hash_value) == 2
            assert len(connection.salt) == 32
            assert connection.sequence_window["low"] == 1
            assert connection.sequence_window["high"] == 2
            assert connection.client_security_mode == SecurityMode.SMB2_NEGOTIATE_SIGNING_REQUIRED
            assert not connection.supports_encryption
            assert connection.require_signing
        finally:
            connection.disconnect()

    def test_dialect_3_0_0(self, smb_real):
        connection = Connection(uuid.uuid4(), smb_real[2], smb_real[3])
        connection.connect(Dialects.SMB_3_0_0)
        try:
            assert connection.dialect == Dialects.SMB_3_0_0
            assert connection.negotiated_dialects == [Dialects.SMB_3_0_0]
            assert connection.gss_negotiate_token is not None
            assert len(connection.preauth_integrity_hash_value) == 2
            assert len(connection.salt) == 32
            assert connection.sequence_window["low"] == 1
            assert connection.sequence_window["high"] == 2
            assert connection.client_security_mode == SecurityMode.SMB2_NEGOTIATE_SIGNING_REQUIRED
            assert connection.supports_encryption
            assert connection.require_signing
        finally:
            connection.disconnect()

    def test_dialect_3_0_2(self, smb_real):
        connection = Connection(uuid.uuid4(), smb_real[2], smb_real[3])
        connection.connect(Dialects.SMB_3_0_2)
        try:
            assert connection.dialect == Dialects.SMB_3_0_2
            assert connection.negotiated_dialects == [Dialects.SMB_3_0_2]
            assert connection.gss_negotiate_token is not None
            assert len(connection.preauth_integrity_hash_value) == 2
            assert len(connection.salt) == 32
            assert connection.sequence_window["low"] == 1
            assert connection.sequence_window["high"] == 2
            assert connection.client_security_mode == SecurityMode.SMB2_NEGOTIATE_SIGNING_REQUIRED
            assert connection.supports_encryption
            assert connection.require_signing
        finally:
            connection.disconnect()

    def test_dialect_3_1_1_not_require_signing(self, smb_real):
        connection = Connection(uuid.uuid4(), smb_real[2], smb_real[3], False)
        connection.connect(Dialects.SMB_3_1_1)
        try:
            assert connection.dialect == Dialects.SMB_3_1_1
            assert connection.negotiated_dialects == [Dialects.SMB_3_1_1]
            assert connection.gss_negotiate_token is not None
            assert len(connection.preauth_integrity_hash_value) == 2
            assert len(connection.salt) == 32
            assert connection.sequence_window["low"] == 1
            assert connection.sequence_window["high"] == 2
            assert (
                connection.client_security_mode == SecurityMode.SMB2_NEGOTIATE_SIGNING_REQUIRED
                if connection.server_security_mode & SecurityMode.SMB2_NEGOTIATE_SIGNING_REQUIRED
                else SecurityMode.SMB2_NEGOTIATE_SIGNING_ENABLED
            )
            assert connection.supports_encryption

            if connection.server_security_mode & SecurityMode.SMB2_NEGOTIATE_SIGNING_REQUIRED:
                assert connection.require_signing
            else:
                assert not connection.require_signing
        finally:
            connection.disconnect()

    def test_dialect_implicit_require_signing(self, smb_real):
        connection = Connection(uuid.uuid4(), smb_real[2], smb_real[3], True)
        connection.connect()
        try:
            assert connection.dialect == Dialects.SMB_3_1_1
            assert connection.negotiated_dialects == [
                Dialects.SMB_2_0_2,
                Dialects.SMB_2_1_0,
                Dialects.SMB_3_0_0,
                Dialects.SMB_3_0_2,
                Dialects.SMB_3_1_1,
            ]
            assert connection.gss_negotiate_token is not None
            assert len(connection.preauth_integrity_hash_value) == 2
            assert len(connection.salt) == 32
            assert connection.sequence_window["low"] == 1
            assert connection.sequence_window["high"] == 2
            assert connection.client_security_mode == SecurityMode.SMB2_NEGOTIATE_SIGNING_REQUIRED
            assert connection.supports_encryption
            assert connection.require_signing
        finally:
            connection.disconnect()

    def test_verify_message_skip(self, smb_real):
        connection = Connection(uuid.uuid4(), smb_real[2], smb_real[3], True)
        connection.connect()
        try:
            header = SMB2HeaderResponse()
            header["message_id"] = 0xFFFFFFFFFFFFFFFF
            connection.verify_signature(header, 0)
        finally:
            connection.disconnect()

    def test_broken_message_worker_closed_socket(self, smb_real):
        connection = Connection(uuid.uuid4(), smb_real[2], smb_real[3], True)
        connection.connect()
        try:
            test_msg = SMB2NegotiateRequest()
            test_req = Request(test_msg, type(test_msg), connection)
            connection.outstanding_requests[666] = test_req

            # Close the connection manually
            connection.transport.close()

            with pytest.raises(SMBConnectionClosed):
                connection.receive(test_req)

            with pytest.raises(SMBConnectionClosed):
                connection.send(SMB2NegotiateRequest())
        finally:
            connection.disconnect()

    def test_broken_message_worker_exception(self, mocker):
        connection = Connection(uuid.uuid4(), "server", 445, True)

        mock_transport = mocker.MagicMock()
        connection.transport = mock_transport
        connection.transport.recv.side_effect = Exception("test")
        connection._process_message_thread()

        with pytest.raises(Exception, match="test"):
            connection.send(SMB2Echo())

        with pytest.raises(Exception, match="test"):
            connection.receive(None)

    def test_message_worker_timeout(self, mocker):
        connection = Connection(uuid.uuid4(), "server", 445, True)

        connection.session_table[1] = mocker.MagicMock()

        mock_send = mocker.MagicMock()
        connection.send = mock_send

        mock_transport = mocker.MagicMock()
        connection.transport = mock_transport
        connection.transport.recv.side_effect = (TimeoutError, b"")

        # Not the best test but better than waiting 10 minutes for the socket to timeout.
        connection._process_message_thread()

        assert mock_send.call_count == 1
        assert isinstance(mock_send.call_args[0][0], SMB2Echo)
        assert mock_send.call_args[1] == {"sid": 1}

    def test_message_worker_timeout_connection_dead(self, mocker):
        connection = Connection(uuid.uuid4(), "server", 445, True)
        connection.dialect = Dialects.SMB_2_1_0

        mock_session = mocker.MagicMock()
        mock_session.session_id = 1
        mock_session.signing_key = b"test"
        mock_session.encryption_key = b"\x00" * 16
        connection.session_table[mock_session.session_id] = mock_session

        mock_transport = mocker.MagicMock()
        connection.transport = mock_transport
        connection.transport.recv.side_effect = (TimeoutError, TimeoutError)

        mock_disconnect = mocker.MagicMock()
        connection.disconnect = mock_disconnect

        # Not the best test but better than waiting 10 minutes for the socket to timeout.
        connection._process_message_thread()

        # First timeout: keepalive echo sent
        assert mock_transport.send.call_count == 1
        assert mock_transport.send.call_args[0][0]["session_id"].get_value() == mock_session.session_id

        # Second timeout: close connection
        assert mock_disconnect.call_count == 1
        with pytest.raises(SMBConnectionClosed):
            connection.receive(None)

    @pytest.mark.parametrize(
        "data, expected_log",
        [
            (_lease_break(), "for unknown lease 11111111111111111111111111111111, nothing to acknowledge"),
            (_oplock_break(), "for unknown file id ffffffffffffffffffffffffffffffff, nothing to acknowledge"),
        ],
        ids=["lease", "oplock"],
    )
    def test_message_worker_break_notification(
        self, mocker: MockerFixture, caplog: pytest.LogCaptureFixture, data: bytes, expected_log: str
    ) -> None:
        connection = Connection(uuid.uuid4(), "server", 445, True)
        mock_transport = mocker.patch.object(connection, "transport")
        mock_transport.recv.side_effect = (_unsolicited_message(Commands.SMB2_OPLOCK_BREAK, data), b"")

        with caplog.at_level("INFO", logger="smbprotocol.connection"):
            _run_receive_thread(connection)

        assert connection._t_exc is None
        assert mock_transport.close.call_count == 0
        assert connection.sequence_window == {"low": 0, "high": 1}
        assert connection._unsolicited_dispatcher._thread is not None
        assert connection._unsolicited_dispatcher._thread.name == "msg_dispatcher-server:445"
        assert expected_log in caplog.text

    def test_message_worker_no_unsolicited_message_no_dispatcher(self, mocker: MockerFixture) -> None:
        connection = Connection(uuid.uuid4(), "server", 445, True)
        mock_transport = mocker.patch.object(connection, "transport")
        mock_transport.recv.side_effect = (b"",)
        _run_receive_thread(connection)

        assert connection._unsolicited_dispatcher._thread is None

    def test_message_worker_break_failure(self, mocker: MockerFixture, caplog: pytest.LogCaptureFixture) -> None:
        connection = Connection(uuid.uuid4(), "server", 445, True)
        mock_process_break = mocker.patch.object(connection, "_process_break", side_effect=(Exception("test"), None))
        mock_transport = mocker.patch.object(connection, "transport")
        mock_transport.recv.side_effect = (
            _unsolicited_message(Commands.SMB2_OPLOCK_BREAK, _lease_break()),
            _unsolicited_message(Commands.SMB2_OPLOCK_BREAK, _oplock_break()),
            b"",
        )
        _run_receive_thread(connection)

        # A failure on the first break neither stops the dispatcher nor the receive thread.
        assert connection._t_exc is None
        assert mock_transport.close.call_count == 0
        assert [c.args[0]["data"].get_value() for c in mock_process_break.call_args_list] == [
            _lease_break(),
            _oplock_break(),
        ]
        assert "Failed to process unsolicited message from the server" in caplog.text

    def test_disconnect_stops_dispatcher(self, mocker: MockerFixture) -> None:
        connection = Connection(uuid.uuid4(), "server", 445, True)
        mock_process_break = mocker.patch.object(connection, "_process_break")
        mock_transport = mocker.patch.object(connection, "transport")
        mock_transport.recv.return_value = b""

        connection._queue_unsolicited(_break_header(_lease_break()))
        dispatcher = connection._unsolicited_dispatcher._thread
        assert dispatcher is not None
        assert dispatcher.is_alive()

        # The receive thread stops the dispatcher once the transport is closed.
        connection._t_worker = threading.Thread(target=connection._process_message_thread)
        connection._t_worker.start()
        connection.disconnect(close=False)

        assert not dispatcher.is_alive()
        assert mock_process_break.call_count == 1

    def test_process_lease_break_acknowledged(self, mocker: MockerFixture, caplog: pytest.LogCaptureFixture) -> None:
        mocked, lease, lease_open = _connection_with_lease(mocker, b"\x11" * 16)
        other_lease = mocked.connection._leases.add_by_key(_lease_open(mocker, 3, 4), b"\x22" * 16, _RWH)
        new_state = LeaseState.SMB2_LEASE_READ_CACHING | LeaseState.SMB2_LEASE_HANDLE_CACHING
        with caplog.at_level("DEBUG", logger="smbprotocol.connection"):
            mocked.connection._process_unsolicited(_break_header(_lease_break(new_state=new_state)))

        assert mocked.send.call_count == 1
        ack = mocked.send.call_args[0][0]
        assert isinstance(ack, SMB2LeaseBreakAcknowledgment)
        assert ack["lease_key"].get_value() == b"\x11" * 16
        assert ack["lease_state"].get_value() == new_state
        assert mocked.send.call_args[1] == {"sid": 1, "tid": 2}
        mocked.receive.assert_called_once_with(mocked.send.return_value)
        assert "SMB2LeaseBreakResponse:" in caplog.text

        assert lease.state == new_state
        assert lease_open.oplock_level == RequestedOplockLevel.SMB2_OPLOCK_LEVEL_LEASE
        assert other_lease.state == _RWH

    def test_process_lease_break_acknowledgment_failed(
        self, mocker: MockerFixture, caplog: pytest.LogCaptureFixture
    ) -> None:
        mocked, lease, lease_open = _connection_with_lease(mocker, b"\x11" * 16)
        other_open = _lease_open(mocker, 3, 4)
        mocked.connection._leases.add_by_key(other_open, b"\x11" * 16, _RWH)
        mocked.receive.side_effect = SMBResponseException(
            _response_header(Commands.SMB2_OPLOCK_BREAK, 1, status=NtStatus.STATUS_FILE_CLOSED)
        )
        mocked.connection._process_unsolicited(
            _break_header(_lease_break(new_state=LeaseState.SMB2_LEASE_READ_CACHING))
        )

        # Sent on the first open of the lease, the failure applies to all of them, [MS-SMB2] 3.2.5.19.4.
        assert mocked.send.call_args[1] == {"sid": 1, "tid": 2}
        assert lease.state == LeaseState.SMB2_LEASE_NONE
        assert lease_open.oplock_level == RequestedOplockLevel.SMB2_OPLOCK_LEVEL_NONE
        assert other_open.oplock_level == RequestedOplockLevel.SMB2_OPLOCK_LEVEL_NONE
        assert "Server failed the SMB2LeaseBreakAcknowledgment with status 0xc0000128" in caplog.text

    def test_process_lease_break_no_ack_required(self, mocker: MockerFixture) -> None:
        mocked, lease, _ = _connection_with_lease(mocker, b"\x11" * 16)
        mocked.connection._process_unsolicited(_break_header(_lease_break(ack_required=False)))

        assert mocked.send.call_count == 0
        assert lease.state == LeaseState.SMB2_LEASE_NONE

    def test_process_lease_break_unknown_lease(self, mocker: MockerFixture) -> None:
        mocked, lease, _ = _connection_with_lease(mocker, b"\x22" * 16)
        mocked.connection._process_unsolicited(_break_header(_lease_break()))

        assert mocked.send.call_count == 0
        assert lease.state == _RWH

    @pytest.mark.parametrize(
        "returned, ack_state",
        [
            (None, _RH),
            (_RH, _RH),
            (LeaseState.SMB2_LEASE_READ_CACHING, LeaseState.SMB2_LEASE_READ_CACHING),
            (LeaseState.SMB2_LEASE_NONE, LeaseState.SMB2_LEASE_NONE),
        ],
        ids=["none-requested", "requested", "subset", "lease-none"],
    )
    def test_process_lease_break_callback(self, mocker: MockerFixture, returned: int | None, ack_state: int) -> None:
        mocked, lease, _ = _connection_with_lease(mocker, b"\x11" * 16)
        mocked.connection._leases.add_by_key(_lease_open(mocker, 3, 4), b"\x11" * 16, _RWH)
        states_during_callback: list[int] = []

        def on_break(lease: Lease, info: LeaseBreakInfo) -> int | None:
            states_during_callback.append(lease.state)
            return returned

        callback = mocker.MagicMock(side_effect=on_break)
        lease._on_break = callback
        mocked.connection._process_unsolicited(_break_header(_lease_break(new_state=_RH)))

        # Called once for the lease, not once per open, while the lease still has the state before the break.
        callback.assert_called_once_with(
            lease, LeaseBreakInfo(current_state=_RWH, new_state=_RH, acknowledgment_required=True)
        )
        assert states_during_callback == [_RWH]
        assert mocked.send.call_args[0][0]["lease_state"].get_value() == ack_state
        assert lease.state == ack_state

    @pytest.mark.parametrize(
        "callback_kwargs, expected_log",
        [
            ({"side_effect": Exception("test")}, "Lease on_break callback failed"),
            # Not a subset of the state the server broke the lease to, [MS-SMB2] 2.2.24.2.
            ({"return_value": _RWH}, "callback returned 7 for a break"),
            # A subset, but handle caching without read caching is not a lease state.
            ({"return_value": LeaseState.SMB2_LEASE_HANDLE_CACHING}, "callback returned 2 for a break"),
            ({"return_value": "invalid"}, "callback returned 'invalid' for a break"),
        ],
        ids=["raises", "not-subset", "not-a-lease-state", "not-a-state"],
    )
    def test_process_lease_break_callback_invalid(
        self,
        mocker: MockerFixture,
        caplog: pytest.LogCaptureFixture,
        callback_kwargs: dict[str, object],
        expected_log: str,
    ) -> None:
        mocked, lease, _ = _connection_with_lease(mocker, b"\x11" * 16)
        lease._on_break = mocker.MagicMock(**callback_kwargs)
        mocked.connection._process_unsolicited(_break_header(_lease_break(new_state=_RH)))

        # Acknowledged with the state the server requested.
        assert mocked.send.call_args[0][0]["lease_state"].get_value() == _RH
        assert lease.state == _RH
        assert expected_log in caplog.text

    def test_process_lease_break_callback_no_ack_required(self, mocker: MockerFixture) -> None:
        mocked, lease, _ = _connection_with_lease(mocker, b"\x11" * 16)
        states_during_callback: list[int] = []

        def on_break(lease: Lease, info: LeaseBreakInfo) -> int | None:
            states_during_callback.append(lease.state)
            return _RWH

        callback = mocker.MagicMock(side_effect=on_break)
        lease._on_break = callback
        mocked.connection._process_unsolicited(_break_header(_lease_break(ack_required=False)))

        # Called so the user knows, the server expects no acknowledgment and the returned state is ignored.
        callback.assert_called_once_with(
            lease,
            LeaseBreakInfo(current_state=_RWH, new_state=LeaseState.SMB2_LEASE_NONE, acknowledgment_required=False),
        )
        assert states_during_callback == [LeaseState.SMB2_LEASE_NONE]
        assert mocked.send.call_count == 0
        assert lease.state == LeaseState.SMB2_LEASE_NONE

    def test_process_lease_break_opens_closed_by_callback(self, mocker: MockerFixture) -> None:
        mocked, lease, lease_open = _connection_with_lease(mocker, b"\x11" * 16)
        other_open = _lease_open(mocker, 3, 4)
        mocked.connection._leases.add_by_key(other_open, b"\x11" * 16, _RWH)

        def close_first(lease: Lease, info: LeaseBreakInfo) -> None:
            mocked.connection._leases.remove(lease_open, lease)

        lease._on_break = close_first
        mocked.connection._process_unsolicited(_break_header(_lease_break(new_state=_RH)))

        # Sent on an open that remains after the callback.
        assert mocked.send.call_args[1] == {"sid": 3, "tid": 4}

        def close_all(lease: Lease, info: LeaseBreakInfo) -> None:
            mocked.connection._leases.remove(other_open, lease)

        lease._on_break = close_all
        mocked.connection._process_unsolicited(_break_header(_lease_break(new_state=LeaseState.SMB2_LEASE_NONE)))

        # Closing every open acknowledges the break, the lease keeps the state of the previous break.
        assert mocked.send.call_count == 1
        assert lease.state == _RH

    def test_message_worker_lease_break_send_failure(
        self, mocker: MockerFixture, caplog: pytest.LogCaptureFixture
    ) -> None:
        mocked, _, _ = _connection_with_lease(mocker, b"\x11" * 16)
        mocked.send.side_effect = SMBException("Request requires 1 credits but only 0 credits are available")
        mocked.transport.recv.side_effect = (
            _unsolicited_message(Commands.SMB2_OPLOCK_BREAK, _lease_break()),
            b"",
        )
        _run_receive_thread(mocked.connection)

        assert mocked.connection._t_exc is None
        assert mocked.transport.close.call_count == 0
        assert "Failed to process unsolicited message from the server" in caplog.text

    @pytest.mark.parametrize(
        "current_level, new_level",
        [
            (RequestedOplockLevel.SMB2_OPLOCK_LEVEL_EXCLUSIVE, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_II),
            (RequestedOplockLevel.SMB2_OPLOCK_LEVEL_EXCLUSIVE, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_NONE),
            (RequestedOplockLevel.SMB2_OPLOCK_LEVEL_BATCH, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_EXCLUSIVE),
            (RequestedOplockLevel.SMB2_OPLOCK_LEVEL_BATCH, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_II),
            (RequestedOplockLevel.SMB2_OPLOCK_LEVEL_BATCH, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_NONE),
        ],
        ids=["exclusive-ii", "exclusive-none", "batch-exclusive", "batch-ii", "batch-none"],
    )
    def test_process_oplock_break_acknowledged(
        self, mocker: MockerFixture, caplog: pytest.LogCaptureFixture, current_level: int, new_level: int
    ) -> None:
        mocked, oplock_open = _connection_with_oplock_open(mocker, current_level)
        with caplog.at_level("DEBUG", logger="smbprotocol.connection"):
            mocked.connection._process_unsolicited(_break_header(_oplock_break(new_level=new_level)))

        assert mocked.send.call_count == 1
        ack = mocked.send.call_args[0][0]
        assert isinstance(ack, SMB2OplockBreakAcknowledgment)
        assert ack["file_id"].get_value() == b"\xff" * 16
        assert ack["oplock_level"].get_value() == new_level
        assert mocked.send.call_args[1] == {"sid": 1, "tid": 2}
        mocked.receive.assert_called_once_with(mocked.send.return_value)
        assert "SMB2OplockBreakResponse:" in caplog.text
        assert oplock_open.oplock_level == new_level

    def test_process_oplock_break_acknowledgment_failed(
        self, mocker: MockerFixture, caplog: pytest.LogCaptureFixture
    ) -> None:
        mocked, oplock_open = _connection_with_oplock_open(mocker, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_BATCH)
        mocked.receive.side_effect = SMBResponseException(
            _response_header(Commands.SMB2_OPLOCK_BREAK, 1, status=NtStatus.STATUS_UNSUCCESSFUL)
        )
        mocked.connection._process_unsolicited(
            _break_header(_oplock_break(new_level=RequestedOplockLevel.SMB2_OPLOCK_LEVEL_II)),
        )

        # [MS-SMB2] 3.2.5.19.3
        assert oplock_open.oplock_level == RequestedOplockLevel.SMB2_OPLOCK_LEVEL_NONE
        assert "Server failed the SMB2OplockBreakAcknowledgment with status 0xc0000001" in caplog.text

    def test_process_oplock_break_level_ii_to_none(self, mocker: MockerFixture) -> None:
        mocked, oplock_open = _connection_with_oplock_open(mocker, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_II)
        mocked.connection._process_unsolicited(_break_header(_oplock_break()))

        assert mocked.send.call_count == 0
        assert oplock_open.oplock_level == RequestedOplockLevel.SMB2_OPLOCK_LEVEL_NONE

    @pytest.mark.parametrize(
        "current_level, new_level",
        [
            (RequestedOplockLevel.SMB2_OPLOCK_LEVEL_NONE, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_NONE),
            (RequestedOplockLevel.SMB2_OPLOCK_LEVEL_II, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_II),
            (RequestedOplockLevel.SMB2_OPLOCK_LEVEL_EXCLUSIVE, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_BATCH),
        ],
        ids=["none-none", "ii-ii", "exclusive-batch"],
    )
    def test_process_oplock_break_invalid_transition(
        self, mocker: MockerFixture, caplog: pytest.LogCaptureFixture, current_level: int, new_level: int
    ) -> None:
        mocked, oplock_open = _connection_with_oplock_open(mocker, current_level)
        mocked.connection._process_unsolicited(_break_header(_oplock_break(new_level=new_level)))

        assert mocked.send.call_count == 0
        assert oplock_open.oplock_level == current_level
        assert "it is not a valid transition" in caplog.text

    @pytest.mark.parametrize(
        "returned, ack_level",
        [
            (None, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_II),
            (RequestedOplockLevel.SMB2_OPLOCK_LEVEL_II, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_II),
            (RequestedOplockLevel.SMB2_OPLOCK_LEVEL_NONE, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_NONE),
        ],
        ids=["none-requested", "requested", "lower"],
    )
    def test_process_oplock_break_callback(self, mocker: MockerFixture, returned: int | None, ack_level: int) -> None:
        mocked, oplock_open = _connection_with_oplock_open(mocker, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_BATCH)
        callback = mocker.MagicMock(return_value=returned)
        oplock_open._on_oplock_break = callback
        mocked.connection._process_unsolicited(
            _break_header(_oplock_break(new_level=RequestedOplockLevel.SMB2_OPLOCK_LEVEL_II))
        )

        callback.assert_called_once_with(
            oplock_open,
            OplockBreakInfo(
                current_level=RequestedOplockLevel.SMB2_OPLOCK_LEVEL_BATCH,
                new_level=RequestedOplockLevel.SMB2_OPLOCK_LEVEL_II,
                acknowledgment_required=True,
            ),
        )
        assert mocked.send.call_args[0][0]["oplock_level"].get_value() == ack_level
        assert oplock_open.oplock_level == ack_level

    @pytest.mark.parametrize(
        "callback_kwargs, expected_log",
        [
            ({"side_effect": Exception("test")}, "on_oplock_break callback failed"),
            # Higher than the level the server broke the oplock to.
            ({"return_value": RequestedOplockLevel.SMB2_OPLOCK_LEVEL_EXCLUSIVE}, "callback returned 8 for a break"),
            ({"return_value": RequestedOplockLevel.SMB2_OPLOCK_LEVEL_LEASE}, "callback returned 255 for a break"),
            ({"return_value": "invalid"}, "callback returned 'invalid' for a break"),
        ],
        ids=["raises", "higher", "not-accepted", "not-a-level"],
    )
    def test_process_oplock_break_callback_invalid(
        self,
        mocker: MockerFixture,
        caplog: pytest.LogCaptureFixture,
        callback_kwargs: dict[str, object],
        expected_log: str,
    ) -> None:
        mocked, oplock_open = _connection_with_oplock_open(mocker, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_BATCH)
        oplock_open._on_oplock_break = mocker.MagicMock(**callback_kwargs)
        mocked.connection._process_unsolicited(
            _break_header(_oplock_break(new_level=RequestedOplockLevel.SMB2_OPLOCK_LEVEL_II))
        )

        # Acknowledged with the level the server requested.
        assert mocked.send.call_args[0][0]["oplock_level"].get_value() == RequestedOplockLevel.SMB2_OPLOCK_LEVEL_II
        assert expected_log in caplog.text

    def test_process_oplock_break_callback_level_ii_to_none(self, mocker: MockerFixture) -> None:
        mocked, oplock_open = _connection_with_oplock_open(mocker, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_II)
        callback = mocker.MagicMock(return_value=RequestedOplockLevel.SMB2_OPLOCK_LEVEL_II)
        oplock_open._on_oplock_break = callback
        mocked.connection._process_unsolicited(_break_header(_oplock_break()))

        # Called so the user knows, the server expects no acknowledgment and the returned level is ignored.
        callback.assert_called_once_with(
            oplock_open,
            OplockBreakInfo(
                current_level=RequestedOplockLevel.SMB2_OPLOCK_LEVEL_II,
                new_level=RequestedOplockLevel.SMB2_OPLOCK_LEVEL_NONE,
                acknowledgment_required=False,
            ),
        )
        assert mocked.send.call_count == 0
        assert oplock_open.oplock_level == RequestedOplockLevel.SMB2_OPLOCK_LEVEL_NONE

    def test_process_oplock_break_closed_by_callback(self, mocker: MockerFixture) -> None:
        mocked, oplock_open = _connection_with_oplock_open(mocker, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_BATCH)

        def close(open: MagicMock, info: OplockBreakInfo) -> None:
            open._connected = False

        oplock_open._on_oplock_break = close
        mocked.connection._process_unsolicited(_break_header(_oplock_break()))

        # Closing the open acknowledges the break.
        assert mocked.send.call_count == 0

    def test_process_oplock_break_unknown_file(self, mocker: MockerFixture, caplog: pytest.LogCaptureFixture) -> None:
        mocked, oplock_open = _connection_with_oplock_open(mocker, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_BATCH)
        oplock_open.file_id = b"\x01" * 16
        mocked.connection.session_table[1].open_table = {oplock_open.file_id: oplock_open}

        with caplog.at_level("INFO", logger="smbprotocol.connection"):
            mocked.connection._process_unsolicited(_break_header(_oplock_break()))

        assert mocked.send.call_count == 0
        assert oplock_open.oplock_level == RequestedOplockLevel.SMB2_OPLOCK_LEVEL_BATCH
        assert "for unknown file id ffffffffffffffffffffffffffffffff" in caplog.text

    def test_message_worker_break_notification_credits(self, mocker: MockerFixture) -> None:
        connection = Connection(uuid.uuid4(), "server", 445, True)
        mock_transport = mocker.patch.object(connection, "transport")
        mock_transport.recv.side_effect = (
            _unsolicited_message(Commands.SMB2_OPLOCK_BREAK, _oplock_break(), credit_response=5),
            b"",
        )
        _run_receive_thread(connection)

        assert connection._t_exc is None
        assert connection.sequence_window == {"low": 0, "high": 6}

    def test_message_worker_break_notification_then_response(self, mocker: MockerFixture) -> None:
        connection = Connection(uuid.uuid4(), "server", 445, True)

        request_header = SMB2HeaderRequest()
        request_header["command"] = Commands.SMB2_ECHO
        request_header["message_id"] = 1
        request = Request(request_header, SMB2Echo, connection)
        connection.outstanding_requests[1] = request

        response_header = SMB2HeaderResponse()
        response_header["command"] = Commands.SMB2_ECHO
        response_header["message_id"] = 1
        response_header["credit_response"] = 1
        response_header["flags"].set_flag(Smb2Flags.SMB2_FLAGS_SERVER_TO_REDIR)
        response_header["data"] = SMB2Echo().pack()

        mock_transport = mocker.patch.object(connection, "transport")
        mock_transport.recv.side_effect = (
            _unsolicited_message(Commands.SMB2_OPLOCK_BREAK, _lease_break()),
            response_header.pack(),
            b"",
        )
        _run_receive_thread(connection)

        assert connection._t_exc is None
        assert request.response_event.is_set()
        assert request.response["message_id"].get_value() == 1

    @pytest.mark.parametrize(
        "status, called",
        [
            (NtStatus.STATUS_SUCCESS, True),
            (NtStatus.STATUS_PENDING, False),
            (NtStatus.STATUS_OBJECT_NAME_NOT_FOUND, False),
        ],
        ids=["success", "pending", "error"],
    )
    def test_message_worker_on_response(self, mocker: MockerFixture, status: int, called: bool) -> None:
        connection = Connection(uuid.uuid4(), "server", 445, True)
        request = Request(_request_header(Commands.SMB2_ECHO, 1), SMB2Echo, connection)
        response_event_set: list[bool] = []
        request._on_response = lambda header: response_event_set.append(request.response_event.is_set())
        connection.outstanding_requests[1] = request

        mock_transport = mocker.patch.object(connection, "transport")
        mock_transport.recv.side_effect = (_response_header(Commands.SMB2_ECHO, 1, status).pack(), b"")
        _run_receive_thread(connection)

        # Only run on a successful response, before the thread waiting for it is woken up.
        assert response_event_set == ([False] if called else [])
        assert request.response_event.is_set()

    def test_message_worker_on_response_failure(self, mocker: MockerFixture, caplog: pytest.LogCaptureFixture) -> None:
        connection = Connection(uuid.uuid4(), "server", 445, True)
        request = Request(_request_header(Commands.SMB2_ECHO, 1), SMB2Echo, connection)
        request._on_response = mocker.MagicMock(side_effect=Exception("test"))
        connection.outstanding_requests[1] = request

        mock_transport = mocker.patch.object(connection, "transport")
        mock_transport.recv.side_effect = (_response_header(Commands.SMB2_ECHO, 1).pack(), b"")
        _run_receive_thread(connection)

        assert connection._t_exc is None
        assert request.response_event.is_set()
        assert "Failed to process the response to message 1" in caplog.text

    def test_send_on_response_from_message(self, mocker: MockerFixture) -> None:
        connection = Connection(uuid.uuid4(), "server", 445, True)
        mocker.patch.object(connection, "transport")
        on_response = mocker.MagicMock()
        create = SMB2CreateRequest()
        create["buffer_path"] = "file.txt".encode("utf-16-le")
        create._on_response = on_response

        create_request, echo_request = connection.send_compound([create, SMB2Echo()], None, None)

        assert create_request._on_response is on_response
        assert echo_request._on_response is None

    def test_stopped_on_symlink_keeps_on_response(self, mocker: MockerFixture) -> None:
        connection = Connection(uuid.uuid4(), "server", 445, True)
        connection.dialect = Dialects.SMB_3_1_1
        mocker.patch.object(connection, "transport")
        tree = mocker.MagicMock()
        tree.share_name = r"\\server\share"
        tree.session.connection = connection
        tree.session.session_id = 1
        tree.session.tree_connect_table = {2: tree}
        connection.session_table[1] = tree.session

        create = SMB2CreateRequest()
        create["buffer_path"] = "link.txt".encode("utf-16-le")
        request_header = _request_header(Commands.SMB2_CREATE, 1)
        request_header["tree_id"] = 2
        request_header["data"] = create.pack()
        request = Request(request_header, SMB2CreateRequest, connection, session_id=1)
        on_response = mocker.MagicMock()
        request._on_response = on_response
        connection.outstanding_requests[1] = request

        link = SMB2SymbolicLinkErrorResponse()
        link["flags"] = SymbolicLinkErrorFlags.SYMLINK_FLAG_RELATIVE
        link.set_name("target.txt", "target.txt")
        error_context = SMB2ErrorContextResponse()
        error_context["error_context_data"] = link
        error = SMB2ErrorResponse()
        error["error_data"] = [error_context]
        request.response = _response_header(
            Commands.SMB2_CREATE, 1, NtStatus.STATUS_STOPPED_ON_SYMLINK, data=error.pack()
        )
        request.response_event.set()

        send_compound = mocker.patch.object(connection, "send_compound", side_effect=Exception("sent"))
        with pytest.raises(Exception, match="sent"):
            connection.receive(request)

        # The CREATE sent again to the link target registers the caller's open, not the one receive() creates for it.
        new_create = send_compound.call_args.args[0][0]
        assert new_create["buffer_path"].get_value() == "target.txt".encode("utf-16-le")
        assert new_create._on_response is on_response

    def test_message_worker_unsolicited_unknown_command(
        self, mocker: MockerFixture, caplog: pytest.LogCaptureFixture
    ) -> None:
        connection = Connection(uuid.uuid4(), "server", 445, True)
        mock_transport = mocker.patch.object(connection, "transport")
        mock_transport.recv.side_effect = (_unsolicited_message(Commands.SMB2_ECHO, SMB2Echo().pack()), b"")
        _run_receive_thread(connection)

        assert connection._t_exc is None
        assert "Discarding unsolicited message from the server with command" in caplog.text

    def test_process_break_unknown_size(self, caplog: pytest.LogCaptureFixture) -> None:
        connection = Connection(uuid.uuid4(), "server", 445, True)
        connection._process_unsolicited(_break_header(b"\x04\x00\x00\x00"))

        assert "unknown structure size 4" in caplog.text

    def test_message_worker_queue_unsolicited_failure(
        self, mocker: MockerFixture, caplog: pytest.LogCaptureFixture
    ) -> None:
        connection = Connection(uuid.uuid4(), "server", 445, True)
        mocker.patch.object(connection, "_queue_unsolicited", side_effect=Exception("test"))
        mock_transport = mocker.patch.object(connection, "transport")
        mock_transport.recv.side_effect = (
            _unsolicited_message(Commands.SMB2_OPLOCK_BREAK, _oplock_break()),
            b"",
        )
        _run_receive_thread(connection)

        assert connection._t_exc is None
        assert mock_transport.close.call_count == 0
        assert "Failed to queue unsolicited message from the server" in caplog.text

    def test_receive_from_worker_thread_raises(self, mocker):
        # receive() on the worker thread would wait for an event only the worker can set.
        connection = Connection(uuid.uuid4(), "server", 445, True)
        fake_worker = mocker.MagicMock()
        fake_worker.ident = threading.get_ident()
        connection._t_worker = fake_worker

        with pytest.raises(SMBException, match="self-deadlock"):
            connection.receive(None)

    def test_verify_fail_no_session(self, smb_real):
        connection = Connection(uuid.uuid4(), smb_real[2], smb_real[3], True)
        connection.connect()
        try:
            header = SMB2HeaderResponse()
            header["message_id"] = 1
            header["flags"].set_flag(Smb2Flags.SMB2_FLAGS_SIGNED)
            with pytest.raises(SMBException) as exc:
                connection.verify_signature(header, 100)
            assert str(exc.value) == "Failed to find session 100 for message verification"
        finally:
            connection.disconnect()

    def test_verify_mistmatch(self, smb_real):
        connection = Connection(uuid.uuid4(), smb_real[2], smb_real[3], True)
        session = Session(connection, smb_real[0], smb_real[1])
        connection.connect()
        try:
            session.connect()
            b_header = connection.preauth_integrity_hash_value[-2]
            header = SMB2HeaderResponse()
            header.unpack(b_header)
            # just set some random values for verification failure
            header["flags"].set_flag(Smb2Flags.SMB2_FLAGS_SIGNED)
            header["signature"] = b"\xff" * 16
            with pytest.raises(SMBException) as exc:
                connection.verify_signature(header, list(connection.session_table.keys())[0], force=True)
            assert "Server message signature could not be verified:" in str(exc.value)
        finally:
            connection.disconnect(True)

    def test_decrypt_invalid_flag(self, smb_real):
        connection = Connection(uuid.uuid4(), smb_real[2], smb_real[3], True)
        session = Session(connection, smb_real[0], smb_real[1])
        connection.connect()
        try:
            session.connect()
            # just get some random message
            b_header = connection.preauth_integrity_hash_value[-1]
            header = SMB2HeaderResponse()
            header.unpack(b_header)
            enc_header = connection._encrypt(header.pack(), session)
            assert isinstance(enc_header, SMB2TransformHeader)
            enc_header["flags"] = 5
            with pytest.raises(SMBException) as exc:
                connection._decrypt(enc_header)
            assert str(exc.value) == "Expecting flag of 0x0001 but got 5 in the SMB Transform Header Response"
        finally:
            connection.disconnect(True)

    def test_decrypt_invalid_session_id(self, smb_real):
        connection = Connection(uuid.uuid4(), smb_real[2], smb_real[3], True)
        session = Session(connection, smb_real[0], smb_real[1])
        connection.connect()
        try:
            session.connect()
            # just get some random message
            b_header = connection.preauth_integrity_hash_value[-1]
            header = SMB2HeaderResponse()
            header.unpack(b_header)
            enc_header = connection._encrypt(header.pack(), session)
            assert isinstance(enc_header, SMB2TransformHeader)
            enc_header["session_id"] = 100
            with pytest.raises(SMBException) as exc:
                connection._decrypt(enc_header)
            assert str(exc.value) == "Failed to find valid session 100 for message decryption"
        finally:
            connection.disconnect(True)

    def test_requested_credits_greater_than_available(self, smb_real):
        connection = Connection(uuid.uuid4(), smb_real[2], smb_real[3], True)
        connection.connect()
        try:
            msg = SMB2IOCTLRequest()
            msg["max_output_response"] = 65538  # results in 2 credits required
            with pytest.raises(SMBException) as exc:
                connection.send(msg, None, None, 0)
            assert str(exc.value) == "Request requires 2 credits but only 1 credits are available"
        finally:
            connection.disconnect()

    def test_send_invalid_tree_id(self, smb_real):
        connection = Connection(uuid.uuid4(), smb_real[2], smb_real[3])
        session = Session(connection, smb_real[0], smb_real[1])
        connection.connect()
        try:
            session.connect()
            msg = SMB2IOCTLRequest()
            msg["file_id"] = b"\xff" * 16
            with pytest.raises(SMBException) as exc:
                connection.send(msg, session.session_id, 10)
            assert str(exc.value) == "Cannot find Tree with the ID 10 in the session tree table"
        finally:
            connection.disconnect()

    def test_connection_echo(self, smb_real):
        """
        SMB2 Echo can be used to request extra credits from the server.
        """
        connection = Connection(uuid.uuid4(), smb_real[2], smb_real[3])
        connection.connect()
        session = Session(connection, smb_real[0], smb_real[1])
        session.connect()
        try:
            actual = connection.echo(sid=session.session_id, credit_request=2)
            assert actual == 2
        finally:
            connection.disconnect(True)

    @pytest.mark.parametrize(
        "key, cipher, signature, data",
        [
            (
                b"\xff" * 16,
                Ciphers.AES_128_CCM,
                b"\xc8\x73\x0c\x9b\xa7\xe5\x9f\x1c\xfd\x37\x51\xa1\x95\xf2\xb3\xac",
                b"\x21\x91\xe3\x0e",
            ),
            (
                b"\xff" * 32,
                Ciphers.AES_256_CCM,
                b"\x3e\xfb\x47\x97\x51\x8a\xab\x05\xc5\x48\xa7\xfc\x20\x74\xf5\x93",
                b"\x2f\x58\x41\xd7",
            ),
        ],
        ids=["AES128_CCM", "AES256_CCM"],
    )
    def test_encrypt_ccm(self, key, cipher, signature, data, monkeypatch):
        def mockurandom(length):
            return b"\xff" * length

        monkeypatch.setattr(os, "urandom", mockurandom)

        connection = Connection(uuid.uuid4(), "server", 445)
        connection.dialect = Dialects.SMB_3_1_1
        connection.cipher_id = cipher
        session = Session(connection, "user", "pass")
        session.session_id = 1
        session.encryption_key = key

        expected = SMB2TransformHeader()
        expected["signature"] = signature
        expected["nonce"] = b"\xff" * 11 + b"\x00" * 5
        expected["original_message_size"] = 4
        expected["flags"] = 1
        expected["session_id"] = 1
        expected["data"] = data

        actual = connection._encrypt(b"\x01\x02\x03\x04", session)
        assert isinstance(actual, SMB2TransformHeader)
        assert actual.pack() == expected.pack()

    @pytest.mark.parametrize(
        "key, cipher, signature, data",
        [
            (
                b"\xff" * 16,
                Ciphers.AES_128_GCM,
                b"\x39\xd8\x32\x34\xd7\x53\xd0\x8e\xc0\xfc\xbe\x33\x01\x5f\x19\xbd",
                b"\xda\x26\x57\x33",
            ),
            (
                b"\xff" * 32,
                Ciphers.AES_256_GCM,
                b"\x45\xe5\xb7\x23\x05\x2e\xca\xd0\x1e\xef\xad\x6f\x04\x87\xe3\x2d",
                b"\xbc\x39\xbd\x81",
            ),
        ],
        ids=["AES128_CCM", "AES256_CCM"],
    )
    def test_encrypt_gcm(self, key, cipher, signature, data, monkeypatch):
        def mockurandom(length):
            return b"\xff" * length

        monkeypatch.setattr(os, "urandom", mockurandom)

        connection = Connection(uuid.uuid4(), "server", 445)
        connection.dialect = Dialects.SMB_3_1_1
        connection.cipher_id = cipher
        session = Session(connection, "user", "pass")
        session.session_id = 1
        session.encryption_key = key

        expected = SMB2TransformHeader()
        expected["signature"] = signature
        expected["nonce"] = b"\xff" * 12 + b"\x00" * 4
        expected["original_message_size"] = 4
        expected["flags"] = 1
        expected["session_id"] = 1
        expected["data"] = data

        actual = connection._encrypt(b"\x01\x02\x03\x04", session)
        assert isinstance(actual, SMB2TransformHeader)
        assert actual.pack() == expected.pack()

    def test_connection_echo_more(self, connected_session):
        """
        When requesting more credit from the server, it will return the
        allocated credits.
        """
        connection, session = connected_session

        actual = connection.echo(sid=session.session_id, credit_request=65535)

        assert actual == 8129

    def test_disconnect_wait_for_thread(self, connected_session):
        """
        Disconnect will continue after the message thread is stopped.
        """
        connection, _ = connected_session
        msg_thread = f"msg_worker-{connection.server_name}:{connection.port}"

        current_threads = [t.name for t in threading.enumerate()]
        assert msg_thread in current_threads

        connection.disconnect()

        current_threads = [t.name for t in threading.enumerate()]
        assert msg_thread not in current_threads

    def test_disconnect_already_disconnected(self, connected_session):
        """
        Disconnect can be called multiple times, and is a noop if
        already disconnected.
        """
        connection, _ = connected_session

        connection.disconnect()
        connection.disconnect()

    def test_stopped_on_symlink_no_buffer(self, connected_session, monkeypatch):
        connection, session = connected_session

        with monkeypatch.context() as m:
            m.setattr(connection.transport, "send", lambda d: None)
            request = connection.send(SMB2Echo(), sid=session.session_id)

        assert len(connection.outstanding_requests) == 1

        error_resp = SMB2ErrorResponse()
        error_resp["error_data"] = []

        response_header = SMB2HeaderResponse()
        response_header["message_id"] = request.message["message_id"].get_value()
        response_header["status"] = NtStatus.STATUS_STOPPED_ON_SYMLINK
        response_header["data"] = error_resp.pack()

        request.response = response_header
        request.response_event.set()

        with pytest.raises(StoppedOnSymlink):
            connection.receive(request)

        assert len(connection.outstanding_requests) == 0

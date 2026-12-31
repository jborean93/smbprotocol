# Changelog

## 1.19.0 - TBD

* Fix Python hanging on exit when waiting for a response from the server that will never be received
  * `Connection.receive` now raises an `SMBException` if called when Python is shutting down, for example when a file or connection that was left open is cleaned up
  * `smbclient` no longer logs off its sessions on exit as this could hang if the server was not responding, the server cleans them up once the connection is closed. Call `smbclient.reset_connection_cache()` to log off before exiting
* Fix the timeout for `Connection.disconnect` and `smbclient.delete_session` only being used for the session logoff and not when closing the files and shares before it
  * The socket is now always closed even if the server does not respond
  * Added the `timeout` kwarg to `Open.close` and `TreeConnect.disconnect`
* Fix the `timeout` for `Connection.receive` being rounded down to whole seconds with a minimum of 1 second, it can now also be a float
* Fix `truncate()` without a size on a file from `smbclient.open_file` removing all the content of the file, it now truncates the file at the current position
* Fix `smbclient.shutil.copyfile`, `copy`, and `copy2` with `follow_symlinks=False` not using the session kwargs, such as `port`, `username`, and `password`, when reading the source symlink

## 1.18.0 - 2026-12-23

* Enforce signature or encryption checks on server responses based on negotiated session
  * Responses are now required to be signed when the session requires signing or the request was signed, regardless of the signed flag in the response header
  * Responses to encrypted requests are now required to be encrypted
  * Responses whose command does not match the request are now rejected
* Drop support for Python 3.10, minimum version is now 3.11
* Added support for Python 3.15
* Detect symlink loops and limit symlink redirection to 63 links when opening a path, these now raise the new `SMBSymlinkLoopError`, a subclass of `SMBLinkRedirectionError`, rather than hitting Python's recursion limit
  * `smbclient` functions raise `SMBOSError` with `errno.ELOOP` for these, like the builtin `os` functions, and `smbclient.path.exists` and `lexists` return `False`
* Fix requests being left in `Connection.outstanding_requests` when a symlink cannot be followed, for example when it points to a local path or another share
* Fix `smbclient.makedirs` looping forever when the share does not exist and the server reports it as `STATUS_NOT_FOUND` - https://github.com/jborean93/smbprotocol/issues/372
* Fix `encrypt=True` being ignored by `smbclient` functions when the session for the server was already registered without encryption, the existing session now has encryption enabled
  * A `ValueError` is now raised if encryption cannot be enabled on the existing session, for example the dialect or server does not support encryption or the session is a guest or anonymous one, previously the data was silently sent unencrypted
* Only cache a DFS referral in `smbclient` when the DFS path in the response is a prefix of the path that was requested
  * A server could previously return a referral for a path it was not asked about, including one for another server, which redirected later requests for that path to a target of its choosing
* Reject file names returned by the server in a directory listing that are empty or contain `\`, `/`, `:`, or a null character
  * A server could previously return a name like `../../file` or an absolute path which `smbclient.shutil.copytree` would write to outside of the local destination directory, the names were also returned as is by `smbclient.listdir`, `smbclient.scandir`, and `smbclient.walk`
  * The listing now fails with an `SMBOSError` with `errno.EINVAL` that contains the name when one is encountered
  * Windows servers could not return such names, Samba servers could have `\` or `:` if `mangled names = no` but attempting to perform an operation on these names would then fail
* Fix `smbclient.scandir` entries and `smbclient.shutil.copytree` not using all the session kwargs provided by the caller, such as `port`, `username`, and `password`
  * Calling `stat()` on an entry, or `is_dir()` and `is_file()` on a symlink entry, and the `copystat` calls in `copytree` would previously connect with the default port and credentials

## 1.17.0 - 2026-07-07

* Drop support for Python 3.9, minimum verison if now 3.10
* Added the `hostname_override` kwarg to `smbprotocol.Session` that can override the hostname used in the SPN for authentication
* Correctly perform a DFS referral lookup in the `query_directory` on a directory
* Fix the `FlagField` str representation when the `flag_type` contains a dunder attribute with an `int` value
* Added some extra flags from MS-SMB2 that have been added recently
* Fix `Connection.client_security_mode` to be `SMB2_NEGOTIATE_SIGNING_REQUIRED` when server reports signing is required
* Solve numerous issues with `smbclient.rmtree` and `ignore_errors` not working with various exceptions
* Make `smbclient.scandir` return a context manager that can close SMB resources. This method should now be called like
  * The return value is still an iterable and will continue to work as it did before but code should still be updated to use the context manager to ensure resources are released

```python
with smbclient.scandir(...) as scan_gen:
    for entry in scan_gen:
        ...
```

* Handle `STATUS_NO_SUCH_FILE` during `smbclient.scandir` when using a pattern that matches no file in the specified path
* Improve various threading race conditions and deadlocks in the underlying client handler

## 1.16.1 - 2026-04-02

* Fix memory leaks in `Structure` and subclasses by converting lambda default values to static methods and using `weakref.proxy` to prevent circular references
* Fix `smbclient.shutil.copyfile` to fallback to client-side copy when server-side SMB copy is not supported (`STATUS_NOT_SUPPORTED`)
* Fix create context offset calculation when opening a file or directory
* Fix potential deadlock when worker thread attempts to disconnect and join itself
* Handle `ECONNABORTED` socket error during connection teardown

## 1.16.0 - 2026-02-09

* Drop support for Python 3.8, minimum version is now 3.9
* Exposed `auth_protocol` and `require_signing` to the various `smbclient` kwargs. This aligns the kwargs with the ones that can be provided to `register_session` directly
* Optimize `SMBDirEntry.is_symlink()`, returned by `smbclient.scandir()` to no longer require any extra SMB calls, this object is returned by APIs such as `
* Raise exception when receiving an SMB `STATUS_STOPPED_ON_SYMLINK` response that contains no reparse buffer data
  * Some SMB servers like macOS do not return this information
* Fix up `smbclient.shutil.copy` and `smbclient.shutil.copy2` to properly pass along the connection `kwargs` to the internal copy call

## 1.15.0 - 2024-11-12

* Update session id lookup logic to comply with MS-SMB2 spec
* Remove connection from global connection cache even if failing to close it
* Added `smbclient.liststreams` as a way to list the Alternate Data Streams in a file/directory
* Added official support for Python 3.13

## 1.14.0 - 2024-08-26

* Dropped support for Python 3.7
* `SMBDirEntryInformation.last_write_time` is now annotated as `datetime.datetime`. Previously, it was `datetime.date`.  https://github.com/jborean93/smbprotocol/issues/279

## 1.13.0 - 2024-03-21

* Added the property `smb_info` on `SMBDirEntry` which returns a named tuple `SMBDirEntryInformation` containing metadata already retrieved in the `scandir` operation.
  * This avoid having to call `stat()` to retrieve data like the file attributes or datetime fields that is already available
* Ensure `DateTimeField` values are set to `UTC` timezones as FILETIME values are in UTC
* Stop using `datetime.datetime.utcfromtimestamp()` as it has been deprecated
* Added default timeout for disconnect operations for 60 seconds to ensure the process doesn't hang forever when closing a broken connection
* `smbprotocol.connection.Connection.disconnect()` now waits (with a timeout) for the message processing threads to be stopped before returning.
* Do not set the SMB SessionId and TreeId in the headers to `0xFFFFFFFF` for related compound requests
+ Ensures the source file for `shutil.copyfile` is opened with `share_access="r"` for better compatibility with files already opened by something else
+ Remove endless authentication loop when the context is complete and no more input messages are needed

## 1.12.0 - 2023-11-09

* Added the `DiskFull` error and message for the NTSTATUS code `0xC000007F` - https://github.com/jborean93/smbprotocol/pull/245

## 1.11.0 - 2023-09-06

* Fix up pre authenticated session id lookups that were failing with Linux ksmbd
* Removes `logging.NullHandler()` being set in the root `smbprotocol` namespace
* Adds basic support for remote to local and vice versa file operations with `smbclient.shutil.copytree`
* Fixes DFS infinite recursion error when dealing with a file that does not exist on a DFS namespace

## 1.10.1 - 2022-11-14

* Raise the original `BadNetworkName` error if the server doesn't indicate it supports DFS or `FSDriverRequired` was raised trying to lookup the DFS information - https://github.com/jborean93/smbprotocol/issues/196
* Fix pre auth session id tracking if the intermediate token messages return 0 as the session id

## 1.10.0 - 2022-11-07

* Require Python 3.7 or newer (dropped 3.6)
* Created PEP 517 compliant package
* Moved all setuptools configuration, except extension information, to `pyproject.toml`
* Migrated project layout to a `src` based structure rather than including it in the project root
* Allow `smbclient.copyfile` to copy files on the same server and not just the same share
* Improve DFS opens by setting the DFS operation header flag when opening a file on a share marked as a DFS share
* Fix negotiate request padding when using a hostname with a length of 8 characters

## 1.9.0 - 2022-02-01

* Fix connection cache reuse for some DFS referral requests
* Add `smbclient.path` to the `smbclient` import allowing `import smbclient; smbclient.path.func()`


## 1.8.3 - 2021-11-19

* Set `additional_information` field in `SMB2SetInfoRequest` to a flags field rather than a single enum as per protocol docs


## 1.8.2 - 2021-11-03

* Add missing `FileAttributes` enum values
* Set messages with `FileAttributes` to be non-strict allowing unknown values in the future to be parsed without an error


## 1.8.1 - 2021-10-27

* Raises `ObjectPathNotFound` if a DFS referral is required but not referrals are available (https://github.com/jborean93/smbprotocol/pull/149)


## 1.8.0 - 2021-10-21

* Added support for 256bit keyed encryption ciphers
* Added support for signing with AES GCM
* Now sends the `SMB2_NETNAME_NEGOTIATE_CONTEXT_ID` with the negotiate request
* Adds the Python requirement of [pykrb5](https://github.com/jborean93/pykrb5) for Kerberos support on non-Windows
* Fix unpacking security descriptor ACEs with extra data on the end - https://github.com/jborean93/smbprotocol/pull/143
* Set `index_number` in `FileInternalInformation` to be an unsigned integer to match the other structures
* Clear out expired DFS referrals to avoid memory leaks and stale DFS information - https://github.com/jborean93/smbprotocol/issues/136


## 1.7.0 - 2021-09-22

* Improve connection health checks to reduce the occurances of an infinite deadlock
* Added more exception error classes
* Added `create_action` to the `Open` object that describes how the file was opened
* Added `follow_symlinks` option to `SMBDirEntry.from_path` to control whether the entry is based on the path or the link target (if there is one)


## 1.6.2 - 2021-08-16

* Fix up cached credential logic when setting `domain_controller` in the initial config singleton


## 1.6.1 - 2021-07-29

* Remove `print()` statement that was used during testing


## 1.6.0 - 2021-07-28

* Dropped support for Python 2.7 and 3.5
* Add performance improvement on reads with large files
* Added the `require_signing` kwarg to `smbclient.register_session()` to allow the caller to control whether signing is required on the connection or not
* Fix `OverflowError` when handling FILETIME values beyond the year 9999 - caps the value to `9999-12-31` due to a Python limitation
* Fix up credit charge calculation which causes a `STATUS_INVALID_PARAMETER` response for certain read/write lengths
* Ensure responses with a failure are cleaned up from the outstanding request table to avoid memory leaks


## 1.5.1 - 2021-05-08

* Unified DFS path handling when using any API that uses a transaction to open the file
  * This includes `smbclient.rename` and `smbclient.replace`
* Fixed up `smbclient.rename` to work with directories
* `smbclient.scandir` will continue to use the connection cache when getting stat information of a dir entry
* `smbclient.shutil.rmtree` will continue to use the connection cache when removing child entries


## 1.5.0 - 2021-03-25

* Added `smbprotocol.exceptions.SMBConnectionClosed` that is raised when trying to send or receive data on a connection that has been closed
* Added `smbprotocol.exceptions.WrongPassword` that is raised when some servers indicate the password is not correct or the account is locked out
* Do not attempt to reuse any cached connections that have been closed in `smbclient`
* Added a lock when writing to the socket, only 1 thread can write a message at a single point in time
* Revamped the SMB receiver code to simplify the logic and make it more durable
    * Removed the TCP recv thread for each connection, now each connection uses just 1 thread instead of 2
    * Be more defensive when reading data from a socket to ensure we get all the data we require
    * Handled server side FIN packets that close the connection unexpectedly, any requests waiting for a response will raise `SMBConnectionClosed`


## 1.4.0 - 2021-02-02

* Fixed up secure negotiation logic when connecting to older SMB dialects
* Will attempt to perform secure negotiation even on older dialects that may not implement it properly
* Added `ClientConfig` option `require_secure_negotiate` to globally turn off secure negotiation if the client wishes
* Fix explicit `ntlm` or `kerberos` authentication when the server response with the initial SPNEGO mech list token


## 1.3.0 - 2021-01-23

* Changed initial credit request from `256` to `64` when creating the SMB session
    * This is done to avoid overloading the SMB server
    * If `smbclient` requires more credits to perform an operation it will request it automatically
* Improve credit handling when reading and writing large amounts of data to reduce the number of requests being made
* Fixed up `write()` in `smbclient.open_file()` to be able to write bytes greater than the `max_write_size`
* Fixed issue when receiving an unknown NtStatus error code from the server
* Added `PipeBusy` exception for `STATUS_PIPE_NOT_AVAILABLE 0xC00000AD` error responses
* Fix credit granting calculation when receiving a compound response
    * Original logic granted `len(responses) - 1` credits than what the server actually given causing errors when the client ran out of credits without it knowing
* Added `auth_protocol` to `Session`, `ClientConfig`, and `register_session()` to control what authentication protocol is used
    * This can be `negotiate` (default), `kerberos`, or `ntlm` where `negotiate` selects `kerberos` or `ntlm` depending on what's available


## 1.2.0 - 2020-09-22

* Added experimental support for DFS shares when using `smbclient` function
* Added `smbclient.ClientConfig()` to set global default options on new connections
* Moved the SMB Header structures to `smbprotocol.header`
* Added `null_terminated` option for a `TextField` value
* Fix broken pipe errors that occur on long running connections by sending a echo request for each connection session every 10 minutes

## 1.1.0 - 2020-08-14

* Speed up logging statements for large messages like a read and write message
* Changed authentication dep to [pyspnego](https://github.com/jborean93/pyspnego) that handles all the authentication work
* Fixed up authentication against hosts that don't present the initial GSSAPI token like Azure File Storage
* Added specific exception types for every `NtStatus` value to make it easier to catch only specific exceptions
* Added the following exceptions  to the list of known exception codes
    * `STATUS_NETWORK_NAME_DELETED`
    * `STATUS_NOT_FOUND`
    * `STATUS_PATH_NOT_COVERED`
    * `STATUS_DFS_UNAVAILABLE`
    * `STATUS_SERVER_UNAVAILABLE`
* Fix session key generation when creating a new session from an existing connection object


## 1.0.1 - 2019-12-12

* Fix issue when reading a large file that exceeds 65KB and raises `STATUS_END_OF_FILE`.
* Fix issue where `listdir`, `scandir`, `walk` would only enumerate a subset of entries in a directories with lots of sub files/folders


## 1.0.0 - 2019-11-30

* Dropped support for Python 2.6 and Python 3.4
* Added the `smbclient` package that provides a higher level API for interactive with SMB servers
* Deprecated `smbprotocol.query_info` in favour of `smbprotocol.file_info`, `query_info` will be removed in the next major release
* Add automatic symlink resolver when a symlink is in the path being opened
* Fix issue when trying to connect to host with IPv6 address
* Fix response parsing for SMB2 Create Response Lease V1 and V2
* Added the ability to set the Oplock level when opening a file
* Revamped the socket listener and message processor to run in a separate thread for faster message resolving
* Added the `FileSystemWatcher` in `change_notify.py` to provider a way to watch for changes on the SMB filesystem
* Added the `.cancel()` method onto a Request to cancel an SMB request on the server


## 0.2.0 - 2019-09-19

* Fix issue where timeout was not being applied to the new connection
* Fix various deprecated regex escape patterns
* Added support for Windows Kerberos and implicit credential support through the optional extra library [pywin32](https://github.com/mhammond/pywin32)
* Simplified the fallback NTLM context object


## 0.1.1 - 2018-09-14

* Fix initial negotiate message not setting connection timeout value
* Fix endless loop when running a compound message that failed


## 0.1.0 - 2018-03-07

Initial release of smbprotocol, it contains the following features

* Support for Dialect 2.0.2 to 3.1.1
* Supports message encryption and signing
* Works with both NTLM and Kerberos auth (latter requiring a non-windows
  library)
* Open files, directories and pipes
* Open command with create_contexts to set extra attributes on an open
* Read/Write the files
* Send IOCTL commands
* Sending of multiple messages in one packet (compounding)

#!/bin/bash -ex

# Set by the workflow to the Python uv installed for the matrix, uv would otherwise
# pick whatever Python it finds first.
if [[ "${GITHUB_ACTIONS}" == "true" && -z "${UV_PYTHON}" ]]; then
    echo "UV_PYTHON is not set, refusing to fall back to the system Python" >&2
    exit 1
fi

source ./build_helpers/lib.sh

lib::setup::smb_server
lib::setup::python_requirements
lib::sanity::run
lib::tests::run

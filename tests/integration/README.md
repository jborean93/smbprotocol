# Smbprotocol Integration Tests

This directory contains files that cna be used for more complex integration tests that aren't easily covered in CI.

It current achieves this by creating a bunch of virtual machines using Vagrant, configuring those hosts using Ansible
then running the tests on the various hosts using Ansible.

### Environment

The environment consists of:

##### Servers

- `TESTLINUX` - Linux test host
- `DC01` - Domain Controller, Windows Server 2019
- `TESTWIN` - Windows test host, Windows Server 2012 R2
- `DFSWIN` - Server with DFS share, Windows Server 2019

All Windows boxes are joined to the `smb.test` (`SMB`) domain.

##### Users

- `vagrant`:`vagrant` - local administrator user on all hosts
- `SMB\smb`:`Password01` - domain user

#### Running tests

To run these tests run the following:

```bash
# Setup the virtual environment
uv venv
uv pip install ansible-core
source .venv/bin/activate

# Setup the virtual machine in either Libvirt or VirtualBox
vagrant up

# Configure the virtual machines and get them ready for the tests
alai run ansible-playbook main.yml -vv

# Run the tests
alai run ansible-playbook tests.yml -vv
```

Before running `main.yml`, download the `artifact` zip from the GitHub Actions workflow to test.
This zip should be placed in the same directory as the playbook as `artifact.zip`.

The following tags are set for `main.yml`

* `template`: Re-template the test files to the test hosts

The following tags are set for `tests.yaml`

* `linux`: Run the tests on the Linux hosts only
* `windows`: Run the tests on the Windows hosts only

"""The fake shell: state, virtual file system, builtins and command routing.

Never imports ``mirage.ssh`` (architecture rule 1); the SSH layer talks to it
through the ``Shell``/``ShellFactory`` protocols in ``mirage.ssh.commands``.
"""

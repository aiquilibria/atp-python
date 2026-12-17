"""
Built-in local servers for a Construct — small MCP servers over stdio

==========================================  ======================================
``python -m atp.construct.servers.shell``   run commands in the working folder
``python -m atp.construct.servers.files``   read and write files of the working
                                            folder, and nothing outside it
==========================================  ======================================

Each is a program a Construct starts as a local server, one process per Task
(``atp.construct.stdio``; grants file shorthand ``{"cmd": "/shell", "local": "shell",
"cwd": …, "env": {…}}``). They use only the standard library and implement the MCP
stdio transport directly (``atp.construct.servers.base``). The working folder is the
folder the process is started in.
"""

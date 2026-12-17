"""Thin wrappers around Windows APIs (ACL, idle time, session lock, DNS adapter…).

Everything Windows-specific in the agent lives here so the rest of the code can be tested with
`winapi.fakes` on any machine, without administrator rights.
"""

"""Runs only inside the no-network, read-only, resource-limited container."""
import os
import resource
import signal
import runpy
import sys

for key, value in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, 30),
                   (resource.RLIMIT_NOFILE, 64), (resource.RLIMIT_NPROC, 32),
                   (resource.RLIMIT_FSIZE, 16 * 1024 * 1024),
                   (resource.RLIMIT_AS, 512 * 1024 * 1024)):
    resource.setrlimit(key, (value, value))
signal.alarm(60)
os.umask(0o077)
sys.path.insert(0, '/opt')
runpy.run_path('/source/poc.py', run_name='__main__')

"""Confinement for structured file operations: no shell, no symlinks or hardlinks."""
from __future__ import annotations
from contextlib import contextmanager
import fcntl, hashlib, os, stat, secrets
from pathlib import Path
from common import Denied, MAX_FILE, path_parts, require, output

def sha(data):
    return hashlib.sha256(data).hexdigest()

class Workspace:
    def __init__(self, root: Path):
        self.root = root

    @contextmanager
    def directory(self, parts, *, lock=False):
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        rootfd = fd
        try:
            if lock: fcntl.flock(rootfd, fcntl.LOCK_EX)
            for p in parts:
                child = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                if fd != rootfd: os.close(fd)
                fd = child
            yield fd
        finally:
            if fd != rootfd: os.close(fd)
            os.close(rootfd)

    def _read(self, fd, name):
        before=os.stat(name,dir_fd=fd,follow_symlinks=False)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink==1,"Only regular, non-hardlinked files are allowed.")
        nfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            st = os.fstat(nfd)
            require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "Only regular, non-hardlinked files are allowed.")
            require(st.st_uid == os.geteuid(), "File is not owned by the development account.")
            require(st.st_size <= MAX_FILE, "File exceeds the 64 KiB text limit.")
            with os.fdopen(os.dup(nfd), "rb") as stream: data = stream.read(MAX_FILE + 1)
            require(len(data) <= MAX_FILE, "File too large.")
            return data, st
        finally: os.close(nfd)

    def read(self, path):
        parts = path_parts(path)
        with self.directory(parts[:-1]) as fd:
            data, st = self._read(fd, parts[-1])
        try: text = data.decode("utf-8")
        except UnicodeError as e: raise Denied("Only UTF-8 text files are supported.") from e
        require("\x00" not in text, "Binary data is not supported.")
        return output(path=path, content=text, sha256=sha(data), size=len(data), mode=oct(st.st_mode & 0o777))

    def list(self, path):
        parts = path_parts(path, root_ok=True)
        items=[]; truncated=False; inspected=0
        with self.directory(parts) as fd, os.scandir(fd) as entries:
            for entry in entries:
                inspected += 1
                if inspected > 1000 or len(items) >= 200:
                    truncated=True; break
                try:
                    path_parts(entry.name)
                    st=entry.stat(follow_symlinks=False)
                except (Denied, OSError): continue
                if stat.S_ISDIR(st.st_mode):
                    kind="directory"
                elif stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.geteuid():
                    kind="file"
                else: continue
                items.append({"name":entry.name,"kind":kind,"size":st.st_size})
        return output(path=path, entries=sorted(items, key=lambda x:x["name"]), truncated=truncated)

    def mkdir(self, path):
        parts=path_parts(path)
        with self.directory(parts[:-1], lock=True) as fd:
            os.mkdir(parts[-1], 0o700, dir_fd=fd)
        return output(path=path)

    def write(self, path, content, expected_sha256):
        parts=path_parts(path)
        require(isinstance(content,str) and "\x00" not in content,"Require UTF-8 text.")
        data=content.encode("utf-8")
        require(len(data)<=MAX_FILE,"File exceeds 64 KiB.")
        require(isinstance(expected_sha256,str) and (expected_sha256=="new" or
                len(expected_sha256)==64 and all(x in "0123456789abcdef" for x in expected_sha256)),
                "Pass 'new' for new files or the previous SHA-256 returned by read_file.")
        name=parts[-1]
        with self.directory(parts[:-1], lock=True) as fd:
            try: old, st = self._read(fd,name)
            except FileNotFoundError:
                require(expected_sha256=="new","File no longer exists.")
                mode=0o600
            else:
                require(expected_sha256!="new" and sha(old)==expected_sha256,"File changed; reread and review.")
                mode=st.st_mode & 0o777
            temp=".mcp2-"+secrets.token_hex(16)
            tmpfd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
            try:
                with os.fdopen(tmpfd,"wb") as dest:
                    dest.write(data); dest.flush(); os.fchmod(dest.fileno(),mode); os.fsync(dest.fileno())
                if expected_sha256=="new":
                    # Link is no-overwrite; unlike rename this cannot clobber a new file.
                    os.link(temp,name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
                    os.unlink(temp,dir_fd=fd)
                else:
                    # Advisory serialization protects simultaneous MCP writes; external edits
                    # require operator coordination. Recheck just before replacement.
                    latest,_=self._read(fd,name)
                    require(sha(latest)==expected_sha256,"File changed during operation.")
                    os.replace(temp,name,src_dir_fd=fd,dst_dir_fd=fd)
                os.fsync(fd)
            finally:
                try: os.unlink(temp,dir_fd=fd)
                except FileNotFoundError: pass
        return output(path=path,sha256=sha(data),size=len(data))

import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { callWindowsUtilitySync } from './windows-bridge.mjs';

/**
 * Platform-neutral filesystem privacy and link-containment helpers.
 *
 * POSIX: enforces O_NOFOLLOW, lstatSync symlink rejection, nlink === 1, and
 * 0o700/0o600 permissions unchanged.
 *
 * Windows: applies protected, non-inheriting owner-only NTFS DACLs at
 * creation time, rejects reparse points (symlinks, NTFS directory junctions,
 * mount points), and validates + operates on the same opened handle wherever
 * possible. This hardens against cross-user access and accidental link
 * traversal; it does not claim complete TOCTOU protection or security
 * isolation against a same-user malicious process.
 */

function windowsError(result, fallbackMessage) {
  const err = new Error(result?.message || fallbackMessage);
  err.code = result?.code || 'WINDOWS_FS_ERROR';
  if (result?.win32_error !== undefined) err.win32_error = result.win32_error;
  return err;
}

export function canonicalPath(filePath) {
  return process.platform === 'win32' ? fs.realpathSync.native(filePath) : fs.realpathSync(filePath);
}

export function assertNoSymlinkComponents(root, targetPath, { onSymlink, onParent, onPart } = {}) {
  let current = root;
  const parts = path.relative(root, targetPath).split(path.sep);
  for (const part of parts) {
    onPart?.(part);
    current = path.join(current, part);
    const stat = fs.lstatSync(current, { throwIfNoEntry: false });
    if (stat?.isSymbolicLink()) {
      if (onSymlink) onSymlink(current, stat);
      else throw new Error(`Path contains a forbidden symlink: ${current}`);
    }
    if (current !== targetPath && stat) onParent?.(current, stat);
  }
  if (process.platform === 'win32') {
    const check = callWindowsUtilitySync({ op: 'check_reparse_path', root, target: targetPath });
    if (!check.ok) {
      if (check.code === 'REPARSE_POINT') {
        if (onSymlink) onSymlink(check.reparse_path || targetPath, null);
        else throw new Error(`Path contains a forbidden Windows reparse point: ${check.reparse_path || targetPath}`);
      } else {
        throw windowsError(check, `Windows reparse-point check failed for ${targetPath}`);
      }
    }
  }
  return targetPath;
}

export function ensurePrivateDirectory(directory, { recursive = true } = {}) {
  if (process.platform === 'win32') {
    const res = callWindowsUtilitySync({ op: 'ensure_private_dir', path: directory, recursive });
    if (!res.ok) throw windowsError(res, `Failed to create private directory: ${directory}`);
    return;
  }
  fs.mkdirSync(directory, { recursive, mode: 0o700 });
}

export function enforcePrivateDirectoryPermissions(directory) {
  if (process.platform === 'win32') {
    const res = callWindowsUtilitySync({ op: 'enforce_private_dir', path: directory });
    if (!res.ok) throw windowsError(res, `Failed to enforce owner-only NTFS ACL on directory: ${directory}`);
    return;
  }
  fs.chmodSync(directory, 0o700);
}

export function writePrivateFileExclusive(file, data) {
  if (process.platform === 'win32') {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
    const res = callWindowsUtilitySync({ op: 'write_private_file_exclusive', path: file, data_base64: buf.toString('base64') });
    if (!res.ok) throw windowsError(res, `Failed to create private file: ${file}`);
    return res;
  }
  fs.writeFileSync(file, data, { flag: 'wx', mode: 0o600 });
  return { ok: true };
}

export function openPrivateFileForWrite(file) {
  if (process.platform === 'win32') {
    // Apply owner-only NTFS DACL atomically at creation time, then reopen and
    // verify the opened handle's inode/file identity and NTFS ACL match the
    // exact file we created.
    const created = writePrivateFileExclusive(file, Buffer.alloc(0));
    const fd = fs.openSync(file, 'r+');
    try {
      const stat = fs.fstatSync(fd, { bigint: true });
      if (!stat.isFile() || stat.nlink !== 1n) {
        throw Object.assign(new Error(`Reopened private file handle failed regular-file verification: ${file}`), { code: 'UNSAFE_HANDLE' });
      }
      if (!created.file_index || stat.ino !== BigInt(created.file_index)) {
        throw Object.assign(new Error(`Private file identity changed between creation and reopen: ${file}`), { code: 'FILE_CHANGED' });
      }
      const verified = callWindowsUtilitySync({ op: 'verify_private_file', path: file });
      if (!verified.ok || verified.acl_private !== true || (created.file_id && verified.file_id !== created.file_id)) {
        throw Object.assign(new Error(`Reopened private file failed security verification: ${file}`), { code: verified.code || 'INSECURE_ACL' });
      }
      return fd;
    } catch (error) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
      throw error;
    }
  }
  return fs.openSync(file, 'wx', 0o600);
}

export function verifyPrivateFileSecurity(file) {
  if (process.platform === 'win32') {
    const res = callWindowsUtilitySync({ op: 'verify_private_file', path: file });
    if (!res.ok) return { ok: false, code: res.code, message: res.message };
    return { ok: res.acl_private === true, code: res.acl_private ? null : 'INSECURE_ACL', message: res.acl_reason || null };
  }
  const stat = fs.lstatSync(file, { throwIfNoEntry: false });
  if (!stat?.isFile() || stat.nlink !== 1 || (stat.mode & 0o777) !== 0o600) {
    return { ok: false, code: 'INSECURE_MODE', message: 'File is missing, linked, or not mode 0600.' };
  }
  return { ok: true, code: null, message: null };
}

export function isPrivateFileMode(stat, file = null) {
  if (process.platform === 'win32') {
    if (!file) return false;
    return verifyPrivateFileSecurity(file).ok;
  }
  return (stat.mode & 0o777) === 0o600;
}

export function readPrivateRegularBytes(file, { errorMessage = 'Private artifacts must be regular files, not links.', requireAcl = true } = {}) {
  if (process.platform === 'win32') {
    const CHUNK_BYTES = 2 * 1024 * 1024;
    const chunks = [];
    let offset = 0;
    let expectedFileId = null;
    while (true) {
      const res = callWindowsUtilitySync({
        op: 'read_private_file',
        path: file,
        require_acl: requireAcl,
        offset,
        max_bytes: CHUNK_BYTES,
      });
      if (!res.ok) {
        if (['REPARSE_POINT', 'NOT_REGULAR_FILE', 'HARD_LINK', 'INSECURE_ACL'].includes(res.code)) {
          throw Object.assign(new Error(`${errorMessage} (${res.message || res.code})`), { code: res.code });
        }
        throw windowsError(res, `Failed to read private regular file: ${file}`);
      }
      if (expectedFileId === null) {
        if (!res.file_id) throw Object.assign(new Error(`${errorMessage} (missing file identity)`), { code: 'STAT_FAILED' });
        expectedFileId = res.file_id;
      } else if (!res.file_id || res.file_id !== expectedFileId) {
        throw Object.assign(new Error(`${errorMessage} (file identity changed during read)`), { code: 'FILE_CHANGED' });
      }
      const chunk = Buffer.from(res.data_base64 || '', 'base64');
      if (chunk.length > 0) chunks.push(chunk);
      offset += chunk.length;
      if (res.eof || chunk.length === 0) break;
    }
    return chunks.length === 1 ? chunks[0] : Buffer.concat(chunks);
  }
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const stat = fs.fstatSync(fd);
    // A concurrent atomic rename can unlink this already opened inode. Its
    // complete snapshot stays valid; hard links and non-files never do.
    if (!stat.isFile() || stat.nlink > 1) throw new Error(errorMessage);
    return fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

export function writeAtomicPrivateFile(file, bytes, { beforeReplace, unlinkTempOnError = true } = {}) {
  const temporary = `${file}.${randomUUID()}.tmp`;
  if (process.platform === 'win32') {
    try {
      writePrivateFileExclusive(temporary, bytes);
      beforeReplace?.();
      const replaced = callWindowsUtilitySync({ op: 'replace_file', from: temporary, to: file });
      if (!replaced.ok) throw windowsError(replaced, `Failed to replace private file: ${file}`);
    } catch (error) {
      if (unlinkTempOnError) {
        try { fs.unlinkSync(temporary); }
        catch (cleanup) { if (cleanup.code !== 'ENOENT') error.cleanup_error = cleanup.message; }
      }
      throw error;
    }
    return bytes;
  }
  const fd = openPrivateFileForWrite(temporary);
  try {
    try {
      fs.writeFileSync(fd, bytes);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    beforeReplace?.();
    fs.renameSync(temporary, file);
  } catch (error) {
    if (unlinkTempOnError) {
      try { fs.unlinkSync(temporary); }
      catch (cleanup) { if (cleanup.code !== 'ENOENT') error.cleanup_error = cleanup.message; }
    }
    throw error;
  }
  return bytes;
}

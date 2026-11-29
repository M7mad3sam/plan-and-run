import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';

/**
 * Platform-neutral filesystem privacy and link-containment helpers.
 * Phase 0 encapsulates existing POSIX semantics without altering behavior.
 */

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
  return targetPath;
}

export function ensurePrivateDirectory(directory, { recursive = true } = {}) {
  fs.mkdirSync(directory, { recursive, mode: 0o700 });
}

export function enforcePrivateDirectoryPermissions(directory) {
  fs.chmodSync(directory, 0o700);
}

export function openPrivateFileForWrite(file) {
  return fs.openSync(file, 'wx', 0o600);
}

export function writePrivateFileExclusive(file, data) {
  fs.writeFileSync(file, data, { flag: 'wx', mode: 0o600 });
}

export function isPrivateFileMode(stat) {
  return (stat.mode & 0o777) === 0o600;
}

export function readPrivateRegularBytes(file, { errorMessage = 'Private artifacts must be regular files, not links.' } = {}) {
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

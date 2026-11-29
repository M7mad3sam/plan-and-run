using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace PlanAndRun
{
    public static class WindowsNativeUtils
    {
        private const int PROTOCOL_VERSION = 1;

        private const uint GENERIC_READ = 0x80000000;
        private const uint GENERIC_WRITE = 0x40000000;
        private const uint READ_CONTROL = 0x00020000;
        private const uint WRITE_DAC = 0x00040000;

        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint FILE_SHARE_DELETE = 0x00000004;

        private const uint CREATE_NEW = 1;
        private const uint OPEN_EXISTING = 3;

        private const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
        private const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;
        private const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;
        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const uint INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF;

        private const int SE_KERNEL_OBJECT = 6;
        private const uint OWNER_SECURITY_INFORMATION = 0x00000001;
        private const uint DACL_SECURITY_INFORMATION = 0x00000004;
        private const uint PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000;

        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const uint CREATE_SUSPENDED = 0x00000004;
        private const uint CREATE_NO_WINDOW = 0x08000000;
        private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
        private const int PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D;
        private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
        private const int JobObjectBasicAccountingInformation = 1;
        private const int JobObjectBasicProcessIdList = 3;
        private const int JobObjectExtendedLimitInformation = 9;

        private const uint MOVEFILE_REPLACE_EXISTING = 0x00000001;

        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 64 * 1024 * 1024 };
        private static readonly SecurityIdentifier CurrentUserSid = WindowsIdentity.GetCurrent().User;

        [StructLayout(LayoutKind.Sequential)]
        private struct SECURITY_ATTRIBUTES
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            [MarshalAs(UnmanagedType.Bool)]
            public bool bInheritHandle;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME
        {
            public uint dwLowDateTime;
            public uint dwHighDateTime;
            public ulong ToUInt64() { return ((ulong)dwHighDateTime << 32) | dwLowDateTime; }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BY_HANDLE_FILE_INFORMATION
        {
            public uint FileAttributes;
            public FILETIME CreationTime;
            public FILETIME LastAccessTime;
            public FILETIME LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFO
        {
            public int cb;
            public IntPtr lpReserved;
            public IntPtr lpDesktop;
            public IntPtr lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFOEX
        {
            public STARTUPINFO StartupInfo;
            public IntPtr lpAttributeList;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public uint dwProcessId;
            public uint dwThreadId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
        {
            public long TotalUserTime;
            public long TotalKernelTime;
            public long ThisPeriodTotalUserTime;
            public long ThisPeriodTotalKernelTime;
            public uint TotalPageFaultCount;
            public uint TotalProcesses;
            public uint ActiveProcesses;
            public uint TotalTerminatedProcesses;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFileAttributesW(string lpFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(IntPtr hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(IntPtr hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ReadFile(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToRead, out uint lpNumberOfBytesRead, IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool WriteFile(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToWrite, out uint lpNumberOfBytesWritten, IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FlushFileBuffers(IntPtr hFile);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool MoveFileExW(string lpExistingFileName, string lpNewFileName, uint dwFlags);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LocalFree(IntPtr hMem);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint GetSecurityInfo(
            IntPtr handle,
            int ObjectType,
            uint SecurityInfo,
            out IntPtr ppsidOwner,
            out IntPtr ppsidGroup,
            out IntPtr ppDacl,
            out IntPtr ppSacl,
            out IntPtr ppSecurityDescriptor);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint SetSecurityInfo(
            IntPtr handle,
            int ObjectType,
            uint SecurityInfo,
            IntPtr psidOwner,
            IntPtr psidGroup,
            IntPtr pDacl,
            IntPtr pSacl);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint GetSecurityDescriptorLength(IntPtr pSecurityDescriptor);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetProcessTimes(IntPtr hProcess, out FILETIME creationTime, out FILETIME exitTime, out FILETIME kernelTime, out FILETIME userTime);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetInformationJobObject(IntPtr hJob, int infoClass, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryInformationJobObject(IntPtr hJob, int infoClass, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength, out uint lpReturnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsProcessInJob(IntPtr ProcessHandle, IntPtr JobHandle, [MarshalAs(UnmanagedType.Bool)] out bool Result);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList, uint dwAttributeCount, uint dwFlags, ref IntPtr lpSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags, IntPtr Attribute, IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateProcessW(
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFOEX lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        private static string Sha256Hex(string text)
        {
            using (var sha = SHA256.Create())
            {
                byte[] bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(text));
                var sb = new StringBuilder(bytes.Length * 2);
                for (int i = 0; i < bytes.Length; i++) sb.Append(bytes[i].ToString("x2"));
                return sb.ToString();
            }
        }

        private static DirectorySecurity BuildOwnerOnlyDirectorySecurity()
        {
            var ds = new DirectorySecurity();
            ds.SetOwner(CurrentUserSid);
            ds.SetAccessRuleProtection(true, false);
            ds.AddAccessRule(new FileSystemAccessRule(
                CurrentUserSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            return ds;
        }

        private static byte[] BuildOwnerOnlyFileSdBinary()
        {
            var fs = new FileSecurity();
            fs.SetOwner(CurrentUserSid);
            fs.SetAccessRuleProtection(true, false);
            fs.AddAccessRule(new FileSystemAccessRule(
                CurrentUserSid,
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            return fs.GetSecurityDescriptorBinaryForm();
        }

        private static byte[] BuildOwnerOnlyDirectoryDaclBinary()
        {
            var ds = BuildOwnerOnlyDirectorySecurity();
            var raw = new RawSecurityDescriptor(ds.GetSecurityDescriptorBinaryForm(), 0);
            byte[] dacl = new byte[raw.DiscretionaryAcl.BinaryLength];
            raw.DiscretionaryAcl.GetBinaryForm(dacl, 0);
            return dacl;
        }

        private static void ApplyOwnerOnlyDaclToHandle(IntPtr handle, bool isDirectory)
        {
            byte[] daclBytes;
            if (isDirectory)
            {
                daclBytes = BuildOwnerOnlyDirectoryDaclBinary();
            }
            else
            {
                var raw = new RawSecurityDescriptor(BuildOwnerOnlyFileSdBinary(), 0);
                daclBytes = new byte[raw.DiscretionaryAcl.BinaryLength];
                raw.DiscretionaryAcl.GetBinaryForm(daclBytes, 0);
            }
            IntPtr daclPtr = Marshal.AllocHGlobal(daclBytes.Length);
            try
            {
                Marshal.Copy(daclBytes, 0, daclPtr, daclBytes.Length);
                uint rc = SetSecurityInfo(
                    handle,
                    SE_KERNEL_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    daclPtr,
                    IntPtr.Zero);
                if (rc != 0) throw new Win32Exception((int)rc, "SetSecurityInfo failed to enforce owner-only NTFS ACL.");
            }
            finally
            {
                Marshal.FreeHGlobal(daclPtr);
            }
        }

        private static bool VerifyHandleOwnerOnlyAcl(IntPtr handle, out string reason)
        {
            IntPtr ownerSidPtr, groupSidPtr, daclPtr, saclPtr, sdPtr;
            uint rc = GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                out ownerSidPtr,
                out groupSidPtr,
                out daclPtr,
                out saclPtr,
                out sdPtr);
            if (rc != 0)
            {
                reason = "GetSecurityInfo failed with Win32 error " + rc;
                return false;
            }
            try
            {
                uint length = GetSecurityDescriptorLength(sdPtr);
                byte[] sdBytes = new byte[length];
                Marshal.Copy(sdPtr, sdBytes, 0, (int)length);
                var raw = new RawSecurityDescriptor(sdBytes, 0);
                if (raw.Owner == null || !raw.Owner.Equals(CurrentUserSid))
                {
                    reason = "Owner SID does not match current user.";
                    return false;
                }
                if ((raw.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0)
                {
                    reason = "NTFS DACL inheritance is not protected.";
                    return false;
                }
                if (raw.DiscretionaryAcl == null || raw.DiscretionaryAcl.Count == 0)
                {
                    reason = "NTFS DACL is empty or null (unrestricted).";
                    return false;
                }
                bool hasCurrentUserAllow = false;
                foreach (GenericAce ace in raw.DiscretionaryAcl)
                {
                    var common = ace as CommonAce;
                    if (common == null)
                    {
                        reason = "Unsupported ACE type present in private NTFS DACL.";
                        return false;
                    }
                    if (common.AceType == AceType.AccessAllowed)
                    {
                        if (!common.SecurityIdentifier.Equals(CurrentUserSid))
                        {
                            reason = "Non-owner principal has Allow ACE: " + common.SecurityIdentifier.Value;
                            return false;
                        }
                        hasCurrentUserAllow = true;
                    }
                }
                if (!hasCurrentUserAllow)
                {
                    reason = "Current user has no Allow ACE on private artifact.";
                    return false;
                }
                reason = null;
                return true;
            }
            finally
            {
                if (sdPtr != IntPtr.Zero) LocalFree(sdPtr);
            }
        }

        private static string GetFinalPath(IntPtr handle)
        {
            var sb = new StringBuilder(32768);
            uint len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0);
            if (len == 0 || len >= sb.Capacity) return null;
            string result = sb.ToString(0, (int)len);
            if (result.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) return @"\\" + result.Substring(8);
            if (result.StartsWith(@"\\?\", StringComparison.Ordinal)) return result.Substring(4);
            return result;
        }

        private static void EnsurePrivateDir(string targetPath, bool recursive)
        {
            string full = Path.GetFullPath(targetPath);
            if (recursive)
            {
                var missing = new Stack<string>();
                string cur = full;
                while (!string.IsNullOrEmpty(cur))
                {
                    uint attrs = GetFileAttributesW(cur);
                    if (attrs != INVALID_FILE_ATTRIBUTES)
                    {
                        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                            throw new IOException("Private directory ancestry contains a reparse point: " + cur);
                        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0)
                            throw new IOException("Private directory parent is not a directory: " + cur);
                        break;
                    }
                    missing.Push(cur);
                    cur = Path.GetDirectoryName(cur);
                }
                var ds = BuildOwnerOnlyDirectorySecurity();
                while (missing.Count > 0)
                {
                    Directory.CreateDirectory(missing.Pop(), ds);
                }
            }
            else
            {
                uint attrs = GetFileAttributesW(full);
                if (attrs != INVALID_FILE_ATTRIBUTES)
                {
                    throw new IOException("EEXIST: directory already exists: " + full);
                }
                Directory.CreateDirectory(full, BuildOwnerOnlyDirectorySecurity());
            }

            // Open handle to verify non-reparse directory and enforce owner-only DACL on the same handle.
            IntPtr hDir = CreateFileW(
                full,
                READ_CONTROL | WRITE_DAC,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                IntPtr.Zero);
            if (hDir == INVALID_HANDLE_VALUE)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to open created private directory handle.");
            try
            {
                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(hDir, out info))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFileInformationByHandle failed on private directory.");
                if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
                    throw new IOException("Private directory is a reparse point or non-directory.");
                ApplyOwnerOnlyDaclToHandle(hDir, true);
            }
            finally
            {
                CloseHandle(hDir);
            }
        }

        private static void EnforcePrivateDir(string targetPath)
        {
            string full = Path.GetFullPath(targetPath);
            IntPtr hDir = CreateFileW(
                full,
                READ_CONTROL | WRITE_DAC,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                IntPtr.Zero);
            if (hDir == INVALID_HANDLE_VALUE)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to open private directory handle.");
            try
            {
                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(hDir, out info))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFileInformationByHandle failed.");
                if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
                    throw new IOException("Private directory is a reparse point or non-directory.");
                ApplyOwnerOnlyDaclToHandle(hDir, true);
            }
            finally
            {
                CloseHandle(hDir);
            }
        }

        private static Dictionary<string, object> WritePrivateFileExclusive(string filePath, byte[] data, bool createOnly)
        {
            string full = Path.GetFullPath(filePath);
            byte[] sdBytes = BuildOwnerOnlyFileSdBinary();
            IntPtr sdPtr = Marshal.AllocHGlobal(sdBytes.Length);
            IntPtr saPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)));
            IntPtr hFile = INVALID_HANDLE_VALUE;
            try
            {
                Marshal.Copy(sdBytes, 0, sdPtr, sdBytes.Length);
                var sa = new SECURITY_ATTRIBUTES
                {
                    nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)),
                    lpSecurityDescriptor = sdPtr,
                    bInheritHandle = false
                };
                Marshal.StructureToPtr(sa, saPtr, false);

                hFile = CreateFileW(
                    full,
                    GENERIC_WRITE | READ_CONTROL,
                    0,
                    saPtr,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    IntPtr.Zero);

                if (hFile == INVALID_HANDLE_VALUE)
                {
                    int err = Marshal.GetLastWin32Error();
                    return new Dictionary<string, object>
                    {
                        { "ok", false },
                        { "code", err == 80 || err == 183 ? "EEXIST" : "WIN32_" + err },
                        { "win32_error", err },
                        { "message", new Win32Exception(err).Message }
                    };
                }

                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(hFile, out info) || (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || info.NumberOfLinks != 1)
                {
                    return new Dictionary<string, object>
                    {
                        { "ok", false },
                        { "code", "UNSAFE_HANDLE" },
                        { "message", "Newly created private file handle failed regular-file verification." }
                    };
                }

                if (data != null && data.Length > 0)
                {
                    int offset = 0;
                    while (offset < data.Length)
                    {
                        int chunkLen = Math.Min(65536, data.Length - offset);
                        byte[] chunk = new byte[chunkLen];
                        Buffer.BlockCopy(data, offset, chunk, 0, chunkLen);
                        uint written;
                        if (!WriteFile(hFile, chunk, (uint)chunkLen, out written, IntPtr.Zero) || written == 0)
                        {
                            int err = Marshal.GetLastWin32Error();
                            return new Dictionary<string, object> { { "ok", false }, { "code", "EIO" }, { "win32_error", err }, { "message", new Win32Exception(err).Message } };
                        }
                        offset += (int)written;
                    }
                }
                if (!FlushFileBuffers(hFile))
                {
                    int err = Marshal.GetLastWin32Error();
                    return new Dictionary<string, object> { { "ok", false }, { "code", "EIO" }, { "win32_error", err }, { "message", new Win32Exception(err).Message } };
                }

                return new Dictionary<string, object> { { "ok", true }, { "path", full } };
            }
            finally
            {
                if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);
                Marshal.FreeHGlobal(saPtr);
                Marshal.FreeHGlobal(sdPtr);
            }
        }

        private static Dictionary<string, object> ReadOrVerifyPrivateFile(string filePath, bool readBytes, bool requireOwnerAcl)
        {
            string full = Path.GetFullPath(filePath);
            IntPtr hFile = CreateFileW(
                full,
                (readBytes ? GENERIC_READ : 0) | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_DELETE,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                IntPtr.Zero);
            if (hFile == INVALID_HANDLE_VALUE)
            {
                int err = Marshal.GetLastWin32Error();
                return new Dictionary<string, object>
                {
                    { "ok", false },
                    { "code", err == 2 || err == 3 ? "ENOENT" : "WIN32_" + err },
                    { "win32_error", err },
                    { "message", new Win32Exception(err).Message }
                };
            }
            try
            {
                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(hFile, out info))
                {
                    int err = Marshal.GetLastWin32Error();
                    return new Dictionary<string, object> { { "ok", false }, { "code", "STAT_FAILED" }, { "win32_error", err }, { "message", new Win32Exception(err).Message } };
                }
                if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                    return new Dictionary<string, object> { { "ok", false }, { "code", "REPARSE_POINT" }, { "message", "Private artifact is a reparse point (symlink/junction)." } };
                if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
                    return new Dictionary<string, object> { { "ok", false }, { "code", "NOT_REGULAR_FILE" }, { "message", "Private artifact is not a regular file." } };
                if (info.NumberOfLinks > 1)
                    return new Dictionary<string, object> { { "ok", false }, { "code", "HARD_LINK" }, { "message", "Private artifact is hard-linked (nlink > 1)." } };

                string finalPath = GetFinalPath(hFile);
                if (string.IsNullOrEmpty(finalPath))
                    return new Dictionary<string, object> { { "ok", false }, { "code", "FINAL_PATH_FAILED" }, { "message", "Could not resolve canonical path from opened handle." } };

                string aclReason;
                bool aclOk = VerifyHandleOwnerOnlyAcl(hFile, out aclReason);
                if (requireOwnerAcl && !aclOk)
                    return new Dictionary<string, object> { { "ok", false }, { "code", "INSECURE_ACL" }, { "message", "Private artifact failed owner-only NTFS ACL verification: " + aclReason } };

                var result = new Dictionary<string, object>
                {
                    { "ok", true },
                    { "final_path", finalPath },
                    { "nlink", (int)info.NumberOfLinks },
                    { "acl_private", aclOk },
                    { "acl_reason", aclReason }
                };

                if (readBytes)
                {
                    using (var ms = new MemoryStream())
                    {
                        byte[] buf = new byte[65536];
                        while (true)
                        {
                            uint n;
                            if (!ReadFile(hFile, buf, (uint)buf.Length, out n, IntPtr.Zero))
                            {
                                int err = Marshal.GetLastWin32Error();
                                return new Dictionary<string, object> { { "ok", false }, { "code", "EIO" }, { "win32_error", err }, { "message", new Win32Exception(err).Message } };
                            }
                            if (n == 0) break;
                            ms.Write(buf, 0, (int)n);
                        }
                        result["data_base64"] = Convert.ToBase64String(ms.ToArray());
                    }
                }
                return result;
            }
            finally
            {
                CloseHandle(hFile);
            }
        }

        private static Dictionary<string, object> CheckReparsePath(string rootPath, string targetPath)
        {
            string root = Path.GetFullPath(rootPath).TrimEnd('\\');
            string target = Path.GetFullPath(targetPath);
            if (!target.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase) && !string.Equals(target, root, StringComparison.OrdinalIgnoreCase))
                return new Dictionary<string, object> { { "ok", false }, { "code", "ESCAPE" }, { "message", "Path escapes root." } };

            uint rootAttrs = GetFileAttributesW(root);
            if (rootAttrs != INVALID_FILE_ATTRIBUTES && (rootAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                return new Dictionary<string, object> { { "ok", false }, { "code", "REPARSE_POINT" }, { "reparse_path", root } };

            if (string.Equals(target, root, StringComparison.OrdinalIgnoreCase))
                return new Dictionary<string, object> { { "ok", true } };

            string rel = target.Substring(root.Length + 1);
            string[] parts = rel.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            string cur = root;
            for (int i = 0; i < parts.Length; i++)
            {
                cur = Path.Combine(cur, parts[i]);
                uint attrs = GetFileAttributesW(cur);
                if (attrs == INVALID_FILE_ATTRIBUTES) continue;
                if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                    return new Dictionary<string, object> { { "ok", false }, { "code", "REPARSE_POINT" }, { "reparse_path", cur } };
            }
            return new Dictionary<string, object> { { "ok", true } };
        }

        private static Dictionary<string, object> QueryProcessIdentity(uint pid)
        {
            IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                if (err == 87) // ERROR_INVALID_PARAMETER -> PID absent
                    return new Dictionary<string, object> { { "ok", true }, { "alive", false }, { "process_identity", null } };
                if (err == 5) // ERROR_ACCESS_DENIED -> process exists, identity unavailable (fail closed)
                    return new Dictionary<string, object> { { "ok", true }, { "alive", true }, { "access_denied", true }, { "process_identity", null } };
                return new Dictionary<string, object> { { "ok", false }, { "code", "WIN32_" + err }, { "message", new Win32Exception(err).Message } };
            }
            try
            {
                FILETIME c, e, k, u;
                if (!GetProcessTimes(hProc, out c, out e, out k, out u))
                {
                    int err = Marshal.GetLastWin32Error();
                    return new Dictionary<string, object> { { "ok", false }, { "code", "WIN32_" + err }, { "message", new Win32Exception(err).Message } };
                }
                // If exitTime is non-zero, process has terminated (handle lingering only).
                if (e.ToUInt64() != 0)
                    return new Dictionary<string, object> { { "ok", true }, { "alive", false }, { "process_identity", null } };

                uint cap = 32768;
                var sb = new StringBuilder((int)cap);
                string imagePath = QueryFullProcessImageNameW(hProc, 0, sb, ref cap) ? sb.ToString(0, (int)cap) : "";
                ulong creation = c.ToUInt64();
                string identity = Sha256Hex(string.Format("{0}\n{1}", creation, imagePath.ToLowerInvariant()));
                return new Dictionary<string, object>
                {
                    { "ok", true },
                    { "alive", true },
                    { "creation_time", creation.ToString() },
                    { "image_path", imagePath },
                    { "process_identity", identity }
                };
            }
            finally
            {
                CloseHandle(hProc);
            }
        }

        private static Dictionary<string, object> PreflightProbe(string nodeExe, string probeRoot)
        {
            var checks = new Dictionary<string, object>
            {
                { "win32_apis", true },
                { "job_objects", false },
                { "job_list_attribute", false },
                { "filesystem_acl", false }
            };

            // 1. Test real Job Object + PROC_THREAD_ATTRIBUTE_JOB_LIST + CREATE_SUSPENDED + containment + cleanup.
            IntPtr hJob = IntPtr.Zero;
            IntPtr attrList = IntPtr.Zero;
            IntPtr jobListMem = IntPtr.Zero;
            var pi = new PROCESS_INFORMATION();
            bool created = false;
            try
            {
                hJob = CreateJobObjectW(IntPtr.Zero, null);
                if (hJob == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateJobObjectW failed");

                var limits = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
                limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                int limitSize = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
                IntPtr limitMem = Marshal.AllocHGlobal(limitSize);
                try
                {
                    Marshal.StructureToPtr(limits, limitMem, false);
                    if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, limitMem, (uint)limitSize))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "SetInformationJobObject failed");
                }
                finally { Marshal.FreeHGlobal(limitMem); }
                checks["job_objects"] = true;

                IntPtr attrSize = IntPtr.Zero;
                InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attrSize);
                attrList = Marshal.AllocHGlobal(attrSize);
                if (!InitializeProcThreadAttributeList(attrList, 1, 0, ref attrSize))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "InitializeProcThreadAttributeList failed");
                jobListMem = Marshal.AllocHGlobal(IntPtr.Size);
                Marshal.Copy(new IntPtr[] { hJob }, 0, jobListMem, 1);
                if (!UpdateProcThreadAttribute(attrList, 0, (IntPtr)PROC_THREAD_ATTRIBUTE_JOB_LIST, jobListMem, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_JOB_LIST) failed");

                var siEx = new STARTUPINFOEX();
                siEx.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
                siEx.lpAttributeList = attrList;
                var cmd = new StringBuilder("\"" + nodeExe + "\" -e \"\"");
                if (!CreateProcessW(nodeExe, cmd, IntPtr.Zero, IntPtr.Zero, false, CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, IntPtr.Zero, Path.GetDirectoryName(nodeExe), ref siEx, out pi))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessW(PROC_THREAD_ATTRIBUTE_JOB_LIST) failed");
                created = true;

                bool inJob;
                if (!IsProcessInJob(pi.hProcess, hJob, out inJob) || !inJob)
                    throw new InvalidOperationException("IsProcessInJob returned false during preflight probe.");
                checks["job_list_attribute"] = true;
            }
            catch (Exception ex)
            {
                return new Dictionary<string, object>
                {
                    { "ok", false },
                    { "code", "JOB_OBJECT_PREFLIGHT_FAILED" },
                    { "message", ex.Message },
                    { "checks", checks }
                };
            }
            finally
            {
                if (created && pi.hProcess != IntPtr.Zero) TerminateProcess(pi.hProcess, 0);
                if (hJob != IntPtr.Zero) TerminateJobObject(hJob, 0);
                if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
                if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
                if (hJob != IntPtr.Zero) CloseHandle(hJob);
                if (attrList != IntPtr.Zero) { DeleteProcThreadAttributeList(attrList); Marshal.FreeHGlobal(attrList); }
                if (jobListMem != IntPtr.Zero) Marshal.FreeHGlobal(jobListMem);
            }

            // 2. Test creation-time owner-only NTFS ACL + handle verification in a disposable probe folder.
            if (!string.IsNullOrEmpty(probeRoot))
            {
                string dir = Path.Combine(probeRoot, ".acl-probe-" + Guid.NewGuid().ToString("N"));
                string file = Path.Combine(dir, "probe.txt");
                try
                {
                    EnsurePrivateDir(dir, true);
                    var w = WritePrivateFileExclusive(file, Encoding.UTF8.GetBytes("ok"), true);
                    if (!(bool)w["ok"]) throw new InvalidOperationException("ACL probe file write failed: " + w["message"]);
                    var v = ReadOrVerifyPrivateFile(file, false, true);
                    if (!(bool)v["ok"]) throw new InvalidOperationException("ACL probe verification failed: " + v["message"]);
                    checks["filesystem_acl"] = true;
                }
                catch (Exception ex)
                {
                    return new Dictionary<string, object>
                    {
                        { "ok", false },
                        { "code", "FILESYSTEM_ACL_PREFLIGHT_FAILED" },
                        { "message", ex.Message },
                        { "checks", checks }
                    };
                }
                finally
                {
                    try { if (File.Exists(file)) File.Delete(file); } catch { }
                    try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
                }
            }

            return new Dictionary<string, object>
            {
                { "ok", true },
                { "checks", checks }
            };
        }

        public static int Serve()
        {
            Console.Out.WriteLine(Json.Serialize(new Dictionary<string, object>
            {
                { "protocol", PROTOCOL_VERSION },
                { "event", "ready" },
                { "user_sid", CurrentUserSid.Value }
            }));
            Console.Out.Flush();

            string line;
            while ((line = Console.In.ReadLine()) != null)
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                Dictionary<string, object> response;
                try
                {
                    var req = Json.Deserialize<Dictionary<string, object>>(line);
                    string op = req["op"] as string;
                    if (op == "query_process_identity")
                    {
                        response = QueryProcessIdentity(Convert.ToUInt32(req["pid"]));
                    }
                    else if (op == "check_reparse_path")
                    {
                        response = CheckReparsePath(req["root"] as string, req["target"] as string);
                    }
                    else if (op == "ensure_private_dir")
                    {
                        EnsurePrivateDir(req["path"] as string, req.ContainsKey("recursive") && Convert.ToBoolean(req["recursive"]));
                        response = new Dictionary<string, object> { { "ok", true } };
                    }
                    else if (op == "enforce_private_dir")
                    {
                        EnforcePrivateDir(req["path"] as string);
                        response = new Dictionary<string, object> { { "ok", true } };
                    }
                    else if (op == "write_private_file_exclusive")
                    {
                        byte[] bytes = Convert.FromBase64String(req["data_base64"] as string ?? "");
                        response = WritePrivateFileExclusive(req["path"] as string, bytes, true);
                    }
                    else if (op == "replace_file")
                    {
                        if (!MoveFileExW(req["from"] as string, req["to"] as string, MOVEFILE_REPLACE_EXISTING))
                        {
                            int err = Marshal.GetLastWin32Error();
                            response = new Dictionary<string, object> { { "ok", false }, { "code", "WIN32_" + err }, { "message", new Win32Exception(err).Message } };
                        }
                        else response = new Dictionary<string, object> { { "ok", true } };
                    }
                    else if (op == "read_private_file")
                    {
                        bool requireAcl = !req.ContainsKey("require_acl") || Convert.ToBoolean(req["require_acl"]);
                        response = ReadOrVerifyPrivateFile(req["path"] as string, true, requireAcl);
                    }
                    else if (op == "verify_private_file")
                    {
                        response = ReadOrVerifyPrivateFile(req["path"] as string, false, true);
                    }
                    else if (op == "preflight_probe")
                    {
                        response = PreflightProbe(req["node_exe"] as string, req.ContainsKey("probe_root") ? (req["probe_root"] as string) : null);
                    }
                    else if (op == "shutdown")
                    {
                        Console.Out.WriteLine(Json.Serialize(new Dictionary<string, object> { { "protocol", PROTOCOL_VERSION }, { "ok", true } }));
                        Console.Out.Flush();
                        return 0;
                    }
                    else
                    {
                        response = new Dictionary<string, object> { { "ok", false }, { "code", "UNKNOWN_OP" }, { "message", "Unknown operation: " + op } };
                    }
                }
                catch (Exception ex)
                {
                    string code = ex.Message != null && ex.Message.StartsWith("EEXIST:") ? "EEXIST" : "HOST_ERROR";
                    response = new Dictionary<string, object> { { "ok", false }, { "code", code }, { "message", ex.Message } };
                }
                response["protocol"] = PROTOCOL_VERSION;
                Console.Out.WriteLine(Json.Serialize(response));
                Console.Out.Flush();
            }
            return 0;
        }
    }
}

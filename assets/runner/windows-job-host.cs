using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace PlanAndRun
{
    public static class WindowsJobHost
    {
        private const int PROTOCOL_VERSION = 1;

        private const uint CREATE_SUSPENDED = 0x00000004;
        private const uint CREATE_NEW_PROCESS_GROUP = 0x00000200;
        private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        private const uint CREATE_NO_WINDOW = 0x08000000;
        private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;

        private const int STARTF_USESTDHANDLES = 0x00000100;
        private const uint HANDLE_FLAG_INHERIT = 0x00000001;

        private const int PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002;
        private const int PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D;

        private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
        private const int JobObjectBasicAccountingInformation = 1;
        private const int JobObjectBasicProcessIdList = 3;
        private const int JobObjectExtendedLimitInformation = 9;

        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const uint SYNCHRONIZE = 0x00100000;
        private const uint CTRL_BREAK_EVENT = 1;
        private const uint INFINITE = 0xFFFFFFFF;
        private const uint WAIT_OBJECT_0 = 0x00000000;

        private static readonly object OutputLock = new object();
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 64 * 1024 * 1024 };

        [StructLayout(LayoutKind.Sequential)]
        private struct SECURITY_ATTRIBUTES
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            [MarshalAs(UnmanagedType.Bool)]
            public bool bInheritHandle;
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

        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME
        {
            public uint dwLowDateTime;
            public uint dwHighDateTime;
            public ulong ToUInt64() { return ((ulong)dwHighDateTime << 32) | dwLowDateTime; }
        }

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
        private static extern bool CreatePipe(out IntPtr hReadPipe, out IntPtr hWritePipe, ref SECURITY_ATTRIBUTES lpPipeAttributes, uint nSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetHandleInformation(IntPtr hObject, uint dwMask, uint dwFlags);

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

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(IntPtr hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetProcessTimes(IntPtr hProcess, out FILETIME creationTime, out FILETIME exitTime, out FILETIME kernelTime, out FILETIME userTime);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ReadFile(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToRead, out uint lpNumberOfBytesRead, IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool WriteFile(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToWrite, out uint lpNumberOfBytesWritten, IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GenerateConsoleCtrlEvent(uint dwCtrlEvent, uint dwProcessGroupId);

        private static void Emit(Dictionary<string, object> payload)
        {
            payload["protocol"] = PROTOCOL_VERSION;
            string line = Json.Serialize(payload);
            lock (OutputLock)
            {
                Console.Out.WriteLine(line);
                Console.Out.Flush();
            }
        }

        private static void EmitError(string code, string message, int win32Error, bool? treeVerifiedAbsent = null)
        {
            var payload = new Dictionary<string, object>
            {
                { "event", "error" },
                { "code", code },
                { "message", message },
                { "win32_error", win32Error }
            };
            if (treeVerifiedAbsent.HasValue) payload["tree_verified_absent"] = treeVerifiedAbsent.Value;
            Emit(payload);
        }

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

        private static string QueryImagePath(IntPtr hProcess)
        {
            uint capacity = 32768;
            var sb = new StringBuilder((int)capacity);
            if (!QueryFullProcessImageNameW(hProcess, 0, sb, ref capacity)) return "";
            return sb.ToString(0, (int)capacity);
        }

        private static bool TryGetCreationTime(IntPtr hProcess, out ulong creationTime)
        {
            FILETIME c, e, k, u;
            if (!GetProcessTimes(hProcess, out c, out e, out k, out u))
            {
                creationTime = 0;
                return false;
            }
            creationTime = c.ToUInt64();
            return true;
        }

        private static bool JobContainsPid(IntPtr hJob, uint targetPid)
        {
            int size = 64 + IntPtr.Size * 128;
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                uint returned;
                if (!QueryInformationJobObject(hJob, JobObjectBasicProcessIdList, buffer, (uint)size, out returned))
                {
                    return false;
                }
                int count = Marshal.ReadInt32(buffer, 4);
                int headerSize = IntPtr.Size == 8 ? 8 : 8;
                for (int i = 0; i < count; i++)
                {
                    IntPtr entry = Marshal.ReadIntPtr(buffer, headerSize + i * IntPtr.Size);
                    if ((ulong)entry.ToInt64() == targetPid) return true;
                }
                return false;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        private static int QueryActiveProcessCount(IntPtr hJob)
        {
            int size = Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                uint returned;
                if (!QueryInformationJobObject(hJob, JobObjectBasicAccountingInformation, buffer, (uint)size, out returned))
                {
                    return -1;
                }
                var info = (JOBOBJECT_BASIC_ACCOUNTING_INFORMATION)Marshal.PtrToStructure(buffer, typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
                return (int)info.ActiveProcesses;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        private static IntPtr BuildUnicodeEnvironmentBlock(object envObj)
        {
            var list = envObj as System.Collections.ArrayList;
            if (list == null) return IntPtr.Zero;
            var entries = new List<KeyValuePair<string, string>>(list.Count);
            foreach (var item in list)
            {
                var pair = item as System.Collections.ArrayList;
                if (pair == null || pair.Count != 2) continue;
                string k = pair[0] as string;
                string v = pair[1] as string ?? "";
                if (string.IsNullOrEmpty(k) || k.IndexOf('\0') >= 0 || v.IndexOf('\0') >= 0) continue;
                entries.Add(new KeyValuePair<string, string>(k, v));
            }
            entries.Sort((a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.Key, b.Key));
            var sb = new StringBuilder();
            foreach (var kv in entries)
            {
                sb.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
            }
            sb.Append('\0');
            byte[] bytes = Encoding.Unicode.GetBytes(sb.ToString());
            IntPtr block = Marshal.AllocHGlobal(bytes.Length);
            Marshal.Copy(bytes, 0, block, bytes.Length);
            return block;
        }

        private static void SafeClose(ref IntPtr handle)
        {
            if (handle != IntPtr.Zero)
            {
                CloseHandle(handle);
                handle = IntPtr.Zero;
            }
        }

        public static int Run()
        {
            IntPtr hJob = IntPtr.Zero;
            IntPtr hParent = IntPtr.Zero;
            IntPtr childStdinRead = IntPtr.Zero, hostStdinWrite = IntPtr.Zero;
            IntPtr hostStdoutRead = IntPtr.Zero, childStdoutWrite = IntPtr.Zero;
            IntPtr hostStderrRead = IntPtr.Zero, childStderrWrite = IntPtr.Zero;
            IntPtr attrList = IntPtr.Zero;
            IntPtr handleListMem = IntPtr.Zero;
            IntPtr jobListMem = IntPtr.Zero;
            IntPtr envBlock = IntPtr.Zero;
            var pi = new PROCESS_INFORMATION();
            bool hasProcess = false;

            try
            {
                string launchLine = Console.In.ReadLine();
                if (string.IsNullOrEmpty(launchLine))
                {
                    EmitError("LAUNCH_PROTOCOL", "Missing launch request on control stream.", 0);
                    return 2;
                }

                var req = Json.Deserialize<Dictionary<string, object>>(launchLine);
                if (req == null || Convert.ToInt32(req["protocol"]) != PROTOCOL_VERSION || (req["command"] as string) != "launch")
                {
                    EmitError("LAUNCH_PROTOCOL", "Unsupported or malformed launch message.", 0);
                    return 2;
                }

                string application = req.ContainsKey("application") ? (req["application"] as string) : null;
                string commandLine = req["command_line"] as string ?? "";
                string cwd = req["cwd"] as string;
                uint parentPid = Convert.ToUInt32(req["parent_pid"]);
                string expectedParentCreation = req.ContainsKey("parent_creation_time") ? (req["parent_creation_time"] as string) : null;
                int resumeTimeoutMs = req.ContainsKey("resume_timeout_ms") ? Convert.ToInt32(req["resume_timeout_ms"]) : 30000;
                bool closeStdinImmediately = req.ContainsKey("close_stdin") && Convert.ToBoolean(req["close_stdin"]);

                hParent = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, false, parentPid);
                if (hParent == IntPtr.Zero)
                {
                    int err = Marshal.GetLastWin32Error();
                    EmitError("PARENT_HANDLE_FAILED", "Could not open supervisor process handle for crash monitoring.", err);
                    return 3;
                }
                ulong parentCreation;
                if (!TryGetCreationTime(hParent, out parentCreation))
                {
                    int err = Marshal.GetLastWin32Error();
                    EmitError("PARENT_IDENTITY_FAILED", "Could not query supervisor process creation time.", err);
                    return 3;
                }
                if (!string.IsNullOrEmpty(expectedParentCreation) && parentCreation.ToString() != expectedParentCreation)
                {
                    EmitError("PARENT_IDENTITY_MISMATCH", "Supervisor PID birth identity mismatch.", 0);
                    return 3;
                }

                // Create unnamed non-inheritable Job Object with KILL_ON_JOB_CLOSE and NO breakaway flags.
                hJob = CreateJobObjectW(IntPtr.Zero, null);
                if (hJob == IntPtr.Zero)
                {
                    int err = Marshal.GetLastWin32Error();
                    EmitError("JOB_CREATE_FAILED", "CreateJobObjectW failed.", err);
                    return 4;
                }

                var extLimits = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
                extLimits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                int limitSize = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
                IntPtr limitMem = Marshal.AllocHGlobal(limitSize);
                try
                {
                    Marshal.StructureToPtr(extLimits, limitMem, false);
                    if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, limitMem, (uint)limitSize))
                    {
                        int err = Marshal.GetLastWin32Error();
                        EmitError("JOB_CONFIG_FAILED", "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed.", err);
                        return 4;
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(limitMem);
                }

                // Create private anonymous stdio pipes; only child ends are marked inheritable.
                var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), lpSecurityDescriptor = IntPtr.Zero, bInheritHandle = true };
                if (!CreatePipe(out childStdinRead, out hostStdinWrite, ref sa, 0)
                    || !CreatePipe(out hostStdoutRead, out childStdoutWrite, ref sa, 0)
                    || !CreatePipe(out hostStderrRead, out childStderrWrite, ref sa, 0))
                {
                    int err = Marshal.GetLastWin32Error();
                    EmitError("PIPE_CREATE_FAILED", "Failed to create worker stdio pipes.", err);
                    return 5;
                }
                if (!SetHandleInformation(hostStdinWrite, HANDLE_FLAG_INHERIT, 0)
                    || !SetHandleInformation(hostStdoutRead, HANDLE_FLAG_INHERIT, 0)
                    || !SetHandleInformation(hostStderrRead, HANDLE_FLAG_INHERIT, 0))
                {
                    int err = Marshal.GetLastWin32Error();
                    EmitError("PIPE_HANDLE_CONFIG_FAILED", "Failed to clear inheritance on host pipe ends.", err);
                    return 5;
                }

                // Build PROC_THREAD_ATTRIBUTE_LIST with JOB_LIST + HANDLE_LIST.
                IntPtr attrSize = IntPtr.Zero;
                InitializeProcThreadAttributeList(IntPtr.Zero, 2, 0, ref attrSize);
                attrList = Marshal.AllocHGlobal(attrSize);
                if (!InitializeProcThreadAttributeList(attrList, 2, 0, ref attrSize))
                {
                    int err = Marshal.GetLastWin32Error();
                    EmitError("ATTR_LIST_INIT_FAILED", "InitializeProcThreadAttributeList failed.", err);
                    return 6;
                }

                IntPtr[] jobHandles = new IntPtr[] { hJob };
                jobListMem = Marshal.AllocHGlobal(IntPtr.Size);
                Marshal.Copy(jobHandles, 0, jobListMem, 1);
                if (!UpdateProcThreadAttribute(attrList, 0, (IntPtr)PROC_THREAD_ATTRIBUTE_JOB_LIST, jobListMem, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero))
                {
                    int err = Marshal.GetLastWin32Error();
                    EmitError("JOB_LIST_ATTR_FAILED", "UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_JOB_LIST) failed.", err);
                    return 6;
                }

                IntPtr[] stdHandles = new IntPtr[] { childStdinRead, childStdoutWrite, childStderrWrite };
                handleListMem = Marshal.AllocHGlobal(IntPtr.Size * stdHandles.Length);
                Marshal.Copy(stdHandles, 0, handleListMem, stdHandles.Length);
                if (!UpdateProcThreadAttribute(attrList, 0, (IntPtr)PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handleListMem, (IntPtr)(IntPtr.Size * stdHandles.Length), IntPtr.Zero, IntPtr.Zero))
                {
                    int err = Marshal.GetLastWin32Error();
                    EmitError("HANDLE_LIST_ATTR_FAILED", "UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_HANDLE_LIST) failed.", err);
                    return 6;
                }

                var siEx = new STARTUPINFOEX();
                siEx.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
                siEx.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
                siEx.StartupInfo.hStdInput = childStdinRead;
                siEx.StartupInfo.hStdOutput = childStdoutWrite;
                siEx.StartupInfo.hStdError = childStderrWrite;
                siEx.lpAttributeList = attrList;

                envBlock = req.ContainsKey("env_entries") ? BuildUnicodeEnvironmentBlock(req["env_entries"]) : IntPtr.Zero;
                var cmdBuf = new StringBuilder(commandLine);
                uint flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | EXTENDED_STARTUPINFO_PRESENT;

                if (!CreateProcessW(application, cmdBuf, IntPtr.Zero, IntPtr.Zero, true, flags, envBlock, cwd, ref siEx, out pi))
                {
                    int err = Marshal.GetLastWin32Error();
                    EmitError("CREATE_PROCESS_FAILED", "CreateProcessW failed: " + new Win32Exception(err).Message, err);
                    return 7;
                }
                hasProcess = true;

                // Close host's copies of child-owned pipe ends immediately.
                SafeClose(ref childStdinRead);
                SafeClose(ref childStdoutWrite);
                SafeClose(ref childStderrWrite);

                // Verify kernel Job Object containment before allowing execution.
                bool inJob;
                if (!IsProcessInJob(pi.hProcess, hJob, out inJob) || !inJob || !JobContainsPid(hJob, pi.dwProcessId))
                {
                    int err = Marshal.GetLastWin32Error();
                    TerminateProcess(pi.hProcess, 1);
                    TerminateJobObject(hJob, 1);
                    EmitError("CONTAINMENT_VERIFICATION_FAILED", "Created worker failed Job Object containment verification; terminated before resume.", err);
                    return 8;
                }

                ulong workerCreation;
                if (!TryGetCreationTime(pi.hProcess, out workerCreation))
                {
                    int err = Marshal.GetLastWin32Error();
                    TerminateProcess(pi.hProcess, 1);
                    TerminateJobObject(hJob, 1);
                    EmitError("WORKER_IDENTITY_FAILED", "Failed to read worker creation time before resume.", err);
                    return 8;
                }
                string imagePath = QueryImagePath(pi.hProcess);
                string processIdentity = Sha256Hex(string.Format("{0}\n{1}", workerCreation, imagePath.ToLowerInvariant()));

                // Publish containment & birth identity and wait for persisted ownership ack before ResumeThread.
                Emit(new Dictionary<string, object>
                {
                    { "event", "contained" },
                    { "pid", pi.dwProcessId },
                    { "creation_time", workerCreation.ToString() },
                    { "image_path", imagePath },
                    { "process_identity", processIdentity },
                    { "job_verified", true }
                });

                string ackLine = null;
                var ackDone = new ManualResetEventSlim(false);
                var ackReader = new Thread(() =>
                {
                    try { ackLine = Console.In.ReadLine(); }
                    catch { ackLine = null; }
                    finally { ackDone.Set(); }
                }) { IsBackground = true };
                ackReader.Start();

                if (!ackDone.Wait(resumeTimeoutMs) || string.IsNullOrEmpty(ackLine))
                {
                    TerminateProcess(pi.hProcess, 1);
                    TerminateJobObject(hJob, 1);
                    int activeAfter = QueryActiveProcessCount(hJob);
                    DateTime waitEnd = DateTime.UtcNow.AddMilliseconds(3000);
                    while (activeAfter > 0 && DateTime.UtcNow < waitEnd) { Thread.Sleep(25); activeAfter = QueryActiveProcessCount(hJob); }
                    EmitError("RESUME_ACK_TIMEOUT", "Supervisor did not acknowledge persisted ownership before resume deadline.", 0, activeAfter == 0);
                    return 9;
                }

                var ack = Json.Deserialize<Dictionary<string, object>>(ackLine);
                if (ack == null || Convert.ToInt32(ack["protocol"]) != PROTOCOL_VERSION || (ack["command"] as string) != "resume")
                {
                    TerminateProcess(pi.hProcess, 1);
                    TerminateJobObject(hJob, 1);
                    int activeAfter = QueryActiveProcessCount(hJob);
                    DateTime waitEnd = DateTime.UtcNow.AddMilliseconds(3000);
                    while (activeAfter > 0 && DateTime.UtcNow < waitEnd) { Thread.Sleep(25); activeAfter = QueryActiveProcessCount(hJob); }
                    EmitError("RESUME_ABORTED", "Supervisor aborted launch before worker resume.", 0, activeAfter == 0);
                    return 9;
                }

                if (closeStdinImmediately) SafeClose(ref hostStdinWrite);

                var stdinLock = new object();
                int terminatedFlag = 0;
                Action terminateAll = () =>
                {
                    if (Interlocked.Exchange(ref terminatedFlag, 1) == 0)
                    {
                        try { TerminateJobObject(hJob, 1); } catch { }
                    }
                };

                // Monitor supervisor liveness independently via OS handle so hard kills trigger immediate cleanup.
                var parentWatcher = new Thread(() =>
                {
                    if (WaitForSingleObject(hParent, INFINITE) == WAIT_OBJECT_0)
                    {
                        terminateAll();
                    }
                }) { IsBackground = true };
                parentWatcher.Start();

                // Pump worker stdout and stderr concurrently.
                Thread stdoutPump = StartPipePump(hostStdoutRead, "stdout");
                Thread stderrPump = StartPipePump(hostStderrRead, "stderr");

                // Monitor versioned control commands and supervisor pipe EOF.
                var controlReader = new Thread(() =>
                {
                    try
                    {
                        string line;
                        while ((line = Console.In.ReadLine()) != null)
                        {
                            if (string.IsNullOrWhiteSpace(line)) continue;
                            Dictionary<string, object> msg;
                            try { msg = Json.Deserialize<Dictionary<string, object>>(line); }
                            catch { continue; }
                            if (msg == null || !msg.ContainsKey("command")) continue;
                            string cmd = msg["command"] as string;
                            if (cmd == "stdin")
                            {
                                string b64 = msg.ContainsKey("data") ? (msg["data"] as string) : null;
                                if (!string.IsNullOrEmpty(b64))
                                {
                                    byte[] chunk = Convert.FromBase64String(b64);
                                    lock (stdinLock)
                                    {
                                        if (hostStdinWrite != IntPtr.Zero)
                                        {
                                            uint written;
                                            WriteFile(hostStdinWrite, chunk, (uint)chunk.Length, out written, IntPtr.Zero);
                                        }
                                    }
                                }
                            }
                            else if (cmd == "stdin_end")
                            {
                                lock (stdinLock) { SafeClose(ref hostStdinWrite); }
                            }
                            else if (cmd == "stop")
                            {
                                int graceMs = msg.ContainsKey("grace_ms") ? Convert.ToInt32(msg["grace_ms"]) : 5000;
                                lock (stdinLock) { SafeClose(ref hostStdinWrite); }
                                // Cooperative stop: best-effort CTRL_BREAK_EVENT to worker process group, then bounded grace.
                                GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pi.dwProcessId);
                                var escalator = new Thread(() =>
                                {
                                    if (graceMs > 0) WaitForSingleObject(pi.hProcess, (uint)graceMs);
                                    terminateAll();
                                }) { IsBackground = true };
                                escalator.Start();
                            }
                            else if (cmd == "terminate")
                            {
                                lock (stdinLock) { SafeClose(ref hostStdinWrite); }
                                terminateAll();
                            }
                            else if (cmd == "query_tree")
                            {
                                Emit(new Dictionary<string, object>
                                {
                                    { "event", "tree_status" },
                                    { "active_processes", QueryActiveProcessCount(hJob) }
                                });
                            }
                        }
                    }
                    catch { }
                    finally
                    {
                        // Control pipe EOF means the Node.js supervisor exited or crashed.
                        lock (stdinLock) { SafeClose(ref hostStdinWrite); }
                        terminateAll();
                    }
                }) { IsBackground = true };
                controlReader.Start();

                if (ResumeThread(pi.hThread) == 0xFFFFFFFF)
                {
                    int err = Marshal.GetLastWin32Error();
                    terminateAll();
                    EmitError("RESUME_FAILED", "ResumeThread failed.", err);
                    return 10;
                }
                SafeClose(ref pi.hThread);

                Emit(new Dictionary<string, object>
                {
                    { "event", "resumed" },
                    { "pid", pi.dwProcessId }
                });

                WaitForSingleObject(pi.hProcess, INFINITE);
                uint exitCode = 1;
                GetExitCodeProcess(pi.hProcess, out exitCode);

                // Clean surviving descendants immediately after leader exit (prevents orphaned pipe holders).
                lock (stdinLock) { SafeClose(ref hostStdinWrite); }
                terminateAll();

                // Wait for stdout/stderr pipes to drain after tree termination.
                stdoutPump.Join(3000);
                stderrPump.Join(3000);

                // Verify zero active processes remain in the Job Object.
                int active = QueryActiveProcessCount(hJob);
                DateTime deadline = DateTime.UtcNow.AddMilliseconds(3000);
                while (active > 0 && DateTime.UtcNow < deadline)
                {
                    Thread.Sleep(25);
                    active = QueryActiveProcessCount(hJob);
                }

                Emit(new Dictionary<string, object>
                {
                    { "event", "exited" },
                    { "exit_code", (int)exitCode },
                    { "tree_verified_absent", active == 0 },
                    { "active_processes", active }
                });
                return 0;
            }
            catch (Exception ex)
            {
                if (hasProcess && pi.hProcess != IntPtr.Zero)
                {
                    try { TerminateProcess(pi.hProcess, 1); } catch { }
                }
                if (hJob != IntPtr.Zero)
                {
                    try { TerminateJobObject(hJob, 1); } catch { }
                }
                EmitError("HOST_EXCEPTION", ex.Message, Marshal.GetLastWin32Error());
                return 11;
            }
            finally
            {
                SafeClose(ref childStdinRead);
                SafeClose(ref hostStdinWrite);
                SafeClose(ref hostStdoutRead);
                SafeClose(ref childStdoutWrite);
                SafeClose(ref hostStderrRead);
                SafeClose(ref childStderrWrite);
                SafeClose(ref pi.hThread);
                SafeClose(ref pi.hProcess);
                SafeClose(ref hJob);
                SafeClose(ref hParent);
                if (attrList != IntPtr.Zero)
                {
                    DeleteProcThreadAttributeList(attrList);
                    Marshal.FreeHGlobal(attrList);
                }
                if (handleListMem != IntPtr.Zero) Marshal.FreeHGlobal(handleListMem);
                if (jobListMem != IntPtr.Zero) Marshal.FreeHGlobal(jobListMem);
                if (envBlock != IntPtr.Zero) Marshal.FreeHGlobal(envBlock);
            }
        }

        private static Thread StartPipePump(IntPtr hPipe, string streamName)
        {
            var thread = new Thread(() =>
            {
                byte[] buffer = new byte[16384];
                while (true)
                {
                    uint read;
                    bool ok = ReadFile(hPipe, buffer, (uint)buffer.Length, out read, IntPtr.Zero);
                    if (!ok || read == 0) break;
                    string b64 = Convert.ToBase64String(buffer, 0, (int)read);
                    Emit(new Dictionary<string, object>
                    {
                        { "event", streamName },
                        { "data", b64 }
                    });
                }
                Emit(new Dictionary<string, object> { { "event", streamName + "_eof" } });
            }) { IsBackground = true };
            thread.Start();
            return thread;
        }
    }
}

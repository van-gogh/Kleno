// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class Logon {
    [StructLayout(LayoutKind.Sequential)]
    struct Startup {
        public int size;
        public IntPtr reserved,desktop,title;
        public int x,y,w,h,cx,cy,attrs,flags;
        public short show,extra;
        public IntPtr data,input,output,error;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Info { public IntPtr process,thread; public int pid,tid; }
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool CreateProcessWithLogonW(string user,string domain,IntPtr password,int logon,
        string exe,StringBuilder args,int flags,IntPtr env,string cwd,ref Startup startup,out Info p);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h,uint timeout);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h,out int code);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    public static int Run(string name,System.Security.SecureString secret,string exe,string command,string dir) {
        Startup s=new Startup(); s.size=Marshal.SizeOf(s);
        IntPtr clear=Marshal.SecureStringToGlobalAllocUnicode(secret);
        Info p;
        try {
            const int LOGON_WITH_PROFILE=1;
            if (!CreateProcessWithLogonW(name,".",clear,LOGON_WITH_PROFILE,exe,new StringBuilder(command),
                    0x08000000,IntPtr.Zero,dir,ref s,out p))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        } finally { Marshal.ZeroFreeGlobalAllocUnicode(clear); }
        try {
            int code;
            if (WaitForSingleObject(p.process,900000)!=0 || !GetExitCodeProcess(p.process,out code))
                throw new Exception("Guest did not finish");
            return code;
        } finally { CloseHandle(p.thread); CloseHandle(p.process); }
    }
}

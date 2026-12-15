using System;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

// Read only TCP listeners. A second binding (including IPv6) must stay visible
// so a caller requiring exactly one 127.0.0.1 listener can reject it.
public sealed class GuardTcpListener
{
    public int OwningProcess { get; private set; }
    public string LocalAddress { get; private set; }

    private const int OwnerPidListener = 3;
    private const int InsufficientBuffer = 122;

    [DllImport("iphlpapi.dll")]
    private static extern int GetExtendedTcpTable([Out] byte[] table, ref int size,
        bool order, int family, int tableClass, int reserved);

    public static GuardTcpListener[] Find(ushort port)
    {
        var matches = new System.Collections.Generic.List<GuardTcpListener>();
        ReadFamily(System.Net.Sockets.AddressFamily.InterNetwork, port, matches);
        ReadFamily(System.Net.Sockets.AddressFamily.InterNetworkV6, port, matches);
        return matches.ToArray();
    }

    private static void ReadFamily(System.Net.Sockets.AddressFamily family, ushort port,
        System.Collections.Generic.List<GuardTcpListener> matches)
    {
        bool ipv6 = family == System.Net.Sockets.AddressFamily.InterNetworkV6;
        // MIB_TCPROW_OWNER_PID and MIB_TCP6ROW_OWNER_PID use different field orders.
        int stride = ipv6 ? 56 : 24;
        int size = 4096;
        for (int attempt = 0; attempt < 5; attempt++)
        {
            var table = new byte[size];
            int result = GetExtendedTcpTable(table, ref size, false, (int)family, OwnerPidListener, 0);
            if (result == InsufficientBuffer) { size = checked(size + 4096); continue; }
            if (result != 0) throw new System.ComponentModel.Win32Exception(result);
            int count = BitConverter.ToInt32(table, 0);
            if (count < 0 || count > (table.Length - 4) / stride)
                throw new InvalidOperationException("InvalidListenerTable");
            for (int row = 4; row < 4 + count * stride; row += stride)
            {
                int offset = row + (ipv6 ? 20 : 8);
                if ((table[offset] << 8 | table[offset + 1]) != port) continue;
                byte[] address = new byte[ipv6 ? 16 : 4];
                Buffer.BlockCopy(table, row + (ipv6 ? 0 : 4), address, 0, address.Length);
                matches.Add(new GuardTcpListener {
                    LocalAddress = new System.Net.IPAddress(address).ToString(),
                    OwningProcess = BitConverter.ToInt32(table, row + stride - 4)
                });
            }
            return;
        }
        throw new InvalidOperationException("ListenerTableUnavailable");
    }
}

public static class DesktopProtectionFilter
{
    private const uint NotFound = 0x80320003;
    private const uint AlreadyExists = 0x80320009;
    private const uint Persistent = 1;
    private const uint Block = 0x1001;
    private const uint NotEqual = 10;
    private const uint DaclInformation = 4;
    private const int ReadFilter = 0x80;
    private static ushort RelayPort;
    private const string Reservation = "@relay", Upstream = "@cage", UpstreamStarter = "@cage-starter";
    private static readonly Guid ListenV6 = new Guid("7ac9de24-17dd-4814-b4bd-a9fbc95a321b");
    private static readonly Guid LocalPort = new Guid("0c1ba1af-5765-453f-af22-a8f791ac775b");
    private static readonly Guid ListenV4 = new Guid("88bb5dad-76d7-4227-9c71-df0a3ed7be7e");
    private static readonly Guid SublayerKey = new Guid("4c61d827-7790-4f48-92ad-6e5f840e8377");
    private static readonly Guid LegacyKey = new Guid("65f4797f-1373-4600-96ba-ab8d4c053896");
    private static readonly Guid ConnectV4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid ConnectV6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid AppId = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid PackageId = new Guid("71bc78fa-f17c-4997-a602-6abb261f351c");
    private static readonly Guid RemoteAddress = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid RemotePort = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid Protocol = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    private static readonly string[] Rules = { "remote IPv4", "non-TCP", "wrong port", "IPv6" };

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Display
    {
        public string Name;
        public string Description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Blob
    {
        public uint Size;
        public IntPtr Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Value
    {
        public uint Type;
        public IntPtr Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Condition
    {
        public Guid Key;
        public uint Match;
        public Value Value;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Sublayer
    {
        public Guid Key;
        public Display Display;
        public uint Flags;
        public IntPtr Provider;
        public Blob ProviderData;
        public ushort Weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Action
    {
        public uint Type;
        public Guid Key;
    }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct Context
    {
        [FieldOffset(0)] public ulong RawContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Filter
    {
        public Guid Key;
        public Display Display;
        public uint Flags;
        public IntPtr Provider;
        public Blob ProviderData;
        public Guid Layer;
        public Guid Sublayer;
        public Value Weight;
        public uint ConditionCount;
        public IntPtr Conditions;
        public Action Action;
        public Context Context;
        public IntPtr Reserved;
        public ulong Id;
        public Value EffectiveWeight;
    }

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmEngineOpen0(string server, uint authentication, IntPtr identity, IntPtr session, out IntPtr engine);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmTransactionCommit0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmTransactionAbort0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmSubLayerAdd0(IntPtr engine, ref Sublayer value, IntPtr security);
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmGetAppIdFromFileName0(string filename, out IntPtr appId);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter value, IntPtr security, IntPtr id);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterGetByKey0(IntPtr engine, ref Guid key, out IntPtr filter);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterGetSecurityInfoByKey0(IntPtr engine, ref Guid key, uint info, IntPtr owner, IntPtr group, out IntPtr dacl, IntPtr sacl, out IntPtr descriptor);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterSetSecurityInfoByKey0(IntPtr engine, ref Guid key, uint info, IntPtr owner, IntPtr group, byte[] dacl, IntPtr sacl);
    [DllImport("fwpuclnt.dll")] private static extern void FwpmFreeMemory0(ref IntPtr memory);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
    [DllImport("advapi32.dll")] private static extern IntPtr FreeSid(IntPtr sid);

    private const string Family = "Claude_pzs8sxrjxfjjc";
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);

    private static bool IsListener(string identity) { return identity == Reservation || identity == Upstream || identity == UpstreamStarter; }
    private static int Count(string identity) { return identity == UpstreamStarter ? 2 : Rules.Length; }
    private static bool IsListenerPermit(string identity, int i)
    {
        return IsListener(identity) && (identity == UpstreamStarter || i % 2 == 0);
    }

    private static void WithApp(string path, System.Action<Condition> action)
    {
        IntPtr app;
        Check(FwpmGetAppIdFromFileName0(path, out app), "Resolve application");
        try { action(Match(AppId, 0, 12, app)); }
        finally { FwpmFreeMemory0(ref app); }
    }

    private static bool Exists(IntPtr engine, Guid key)
    {
        IntPtr filter;
        uint result = FwpmFilterGetByKey0(engine, ref key, out filter);
        if (result == NotFound) return false;
        Check(result, "Inspect installed filter");
        FwpmFreeMemory0(ref filter);
        return true;
    }

    public static bool Present(bool legacy)
    {
        IntPtr engine = Open();
        try
        {
            Guid layer = legacy ? LegacyKey : SublayerKey;
            for (int i = 0; i < 4; i++) if (Exists(engine, Key(layer, Family, i))) return true;
            if (!legacy) for (int i = 0; i < 4; i++)
                if (Exists(engine, Key(Reservation, i)) || Exists(engine, Key(Upstream, i)) || (i < Count(UpstreamStarter) && Exists(engine, Key(UpstreamStarter, i)))) return true;
            return false;
        }
        finally { FwpmEngineClose0(engine); }
    }

    public static void Replace(string[] paths, string[] retained, string node, ushort port, string mihomo, ushort cagePort, string cageStarter, string owner)
    {
        if (!IncludesDesktop(paths) || port < 1024 || cagePort < 1024 || port == cagePort) throw new ArgumentException("Invalid guard manifest.");
        var sid = new SecurityIdentifier(owner);
        RelayPort = port;
        Transact(delegate(IntPtr engine) {
            EnsureSublayer(engine);
            foreach (string path in retained) if (Array.IndexOf(paths, path) < 0) RemoveRules(engine, path);
            foreach (string path in paths)
                WithApp(path, delegate(Condition id) { AddRules(engine, path, id); });
            IntPtr package;
            Check(unchecked((uint)DeriveAppContainerSidFromAppContainerName(Family, out package)), "Resolve package SID");
            try { AddRules(engine, Family, Match(PackageId, 0, 13, package)); }
            finally { FreeSid(package); }
            WithApp(node, delegate(Condition id) { AddRules(engine, Reservation, id, port); });
            WithApp(mihomo, delegate(Condition id) { AddRules(engine, Upstream, id, cagePort); });
            // Cage probes this port before starting its bundled core. Allow just
            // its configured executable while the existing catch-all block stays.
            WithApp(cageStarter, delegate(Condition id) { AddRules(engine, UpstreamStarter, id, cagePort); });
        });
        IntPtr access = Open();
        try
        {
            foreach (string path in paths) GrantRead(access, path, sid);
            GrantRead(access, Family, sid);
            GrantRead(access, Reservation, sid);
            GrantRead(access, Upstream, sid);
            GrantRead(access, UpstreamStarter, sid);
        }
        finally { FwpmEngineClose0(access); }
    }

    private static bool IncludesDesktop(string[] paths)
    {
        return paths != null && Array.Exists(paths, path =>
            String.Equals(System.IO.Path.GetFileName(path), "Claude.exe", StringComparison.OrdinalIgnoreCase));
    }

    public static bool Verify(string[] paths, ushort port, string node, string mihomo, ushort cagePort, string cageStarter)
    {
        RelayPort = port;
        IntPtr engine = Open();
        try
        {
            if (!IncludesDesktop(paths) || port < 1024 || cagePort < 1024 || port == cagePort) return false;
            IntPtr package;
            Check(unchecked((uint)DeriveAppContainerSidFromAppContainerName(Family, out package)), "Resolve package SID");
            try
            {
                if (!HasRules(engine, Family, Match(PackageId, 0, 13, package), 0)) return false;
            }
            finally { FreeSid(package); }
            bool valid = true;
            WithApp(node, delegate(Condition id) { valid &= HasRules(engine, Reservation, id, port); });
            WithApp(mihomo, delegate(Condition id) { valid &= HasRules(engine, Upstream, id, cagePort); });
            WithApp(cageStarter, delegate(Condition id) { valid &= HasRules(engine, UpstreamStarter, id, cagePort); });
            foreach (string path in paths)
                WithApp(path, delegate(Condition id) { valid &= HasRules(engine, path, id, 0); });
            return valid;
        }
        finally { FwpmEngineClose0(engine); }
    }

    public static void Remove(string[] paths, bool legacy)
    {
        Transact(delegate(IntPtr engine) {
            if (legacy)
            {
                foreach (string id in new System.Collections.Generic.List<string>(paths) { Family })
                    for (int i = 0; i < Rules.Length; i++)
                    {
                        if (String.Equals(System.IO.Path.GetFileName(id), "firefox.exe", StringComparison.OrdinalIgnoreCase)) continue;
                        Guid key = Key(LegacyKey, id, i);
                        uint result = FwpmFilterDeleteByKey0(engine, ref key);
                        if (result != NotFound) Check(result, "Remove legacy guard filter");
                    }
                return;
            }
            foreach (string path in paths) RemoveRules(engine, path);
            RemoveRules(engine, Family);
            RemoveRules(engine, Reservation);
            RemoveRules(engine, Upstream);
            RemoveRules(engine, UpstreamStarter);
            Guid layer = SublayerKey;
            uint removed = FwpmSubLayerDeleteByKey0(engine, ref layer);
            if (removed != 0x80320007) Check(removed, "Remove empty guard sublayer");
        });
    }

    private static void GrantRead(IntPtr engine, string identity, SecurityIdentifier user)
    {
        for (int i = 0; i < Count(identity); i++)
        {
            Guid key = Key(identity, i);
            IntPtr dacl, descriptor;
            Check(FwpmFilterGetSecurityInfoByKey0(engine, ref key, DaclInformation, IntPtr.Zero,
                IntPtr.Zero, out dacl, IntPtr.Zero, out descriptor), "Read guard permissions");
            try
            {
                if (dacl == IntPtr.Zero) throw new InvalidOperationException("Guard filter has no DACL");
                byte[] bytes = new byte[unchecked((ushort)Marshal.ReadInt16(dacl, 2))];
                Marshal.Copy(dacl, bytes, 0, bytes.Length);
                RawAcl acl = new RawAcl(bytes, 0);
                int index = 0;
                while (index < acl.Count && !acl[index].IsInherited) index++;
                foreach (GenericAce candidate in acl)
                {
                    CommonAce ace = candidate as CommonAce;
                    if (ace != null && ace.AceQualifier == AceQualifier.AccessAllowed &&
                        ace.SecurityIdentifier.Equals(user) && (ace.AccessMask & ReadFilter) != 0)
                    {
                        index = -1;
                        break;
                    }
                }
                if (index < 0) continue;
                acl.InsertAce(index, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, ReadFilter, user, false, null));
                byte[] updated = new byte[acl.BinaryLength];
                acl.GetBinaryForm(updated, 0);
                Check(FwpmFilterSetSecurityInfoByKey0(engine, ref key, DaclInformation,
                    IntPtr.Zero, IntPtr.Zero, updated, IntPtr.Zero), "Grant guard read access");
            }
            finally { FwpmFreeMemory0(ref descriptor); }
        }
    }

    private static void EnsureSublayer(IntPtr engine)
    {
        Sublayer sublayer = new Sublayer {
            Key = SublayerKey,
            Display = new Display { Name = "Claude Desktop Protection" },
            Flags = Persistent,
            Weight = 0xF100
        };
        uint result = FwpmSubLayerAdd0(engine, ref sublayer, IntPtr.Zero);
        if (result != AlreadyExists) Check(result, "Register WFP sublayer");
    }

    private static Condition[][] Conditions(string identity, Condition owner, ushort port)
    {
        if (IsListener(identity))
        {
            Condition local = Match(LocalPort, 0, 2, new IntPtr(port));
            if (identity == UpstreamStarter) return new[] { new[] { owner, local }, new[] { owner, local } };
            return new[] { new[] { owner, local }, new[] { local }, new[] { owner, local }, new[] { local } };
        }
        // WFP represents IPv4 addresses as host-order UINT32 values.
        return new[] {
            new[] { owner, Match(RemoteAddress, NotEqual, 3, new IntPtr(0x7F000001)) },
            new[] { owner, Match(Protocol, NotEqual, 1, new IntPtr(6)) },
            new[] { owner, Match(Protocol, 0, 1, new IntPtr(6)), Match(RemotePort, NotEqual, 2, new IntPtr(RelayPort)) },
            new[] { owner }
        };
    }

    private static Guid Layer(string identity, int i)
    {
        if (identity == UpstreamStarter) return i == 0 ? ListenV4 : ListenV6;
        if (IsListener(identity)) return i < 2 ? ListenV4 : ListenV6;
        return i == 3 ? ConnectV6 : ConnectV4;
    }

    private static void AddRules(IntPtr engine, string identity, Condition owner, ushort port = 0)
    {
        RemoveRules(engine, identity);
        var definition = Conditions(identity, owner, port);
        for (int i = 0; i < definition.Length; i++) Add(engine, identity, i, Layer(identity, i), definition[i]);
    }

    private static void Add(IntPtr engine, string identity, int rule, Guid layer, params Condition[] conditions)
    {
        int size = Marshal.SizeOf(typeof(Condition));
        IntPtr memory = Marshal.AllocHGlobal(size * conditions.Length);
        try
        {
            for (int i = 0; i < conditions.Length; i++)
                Marshal.StructureToPtr(conditions[i], IntPtr.Add(memory, i * size), false);
            Filter filter = new Filter {
                Key = Key(identity, rule), Layer = layer, Sublayer = SublayerKey, Flags = Persistent,
                Display = new Display { Name = "Claude Desktop Protection - " + (IsListener(identity) ? "dedicated listener" : Rules[rule]) },
                ConditionCount = (uint)conditions.Length, Conditions = memory, Action = new Action { Type = Block }
            };
            if (IsListener(identity))
            {
                bool permit = IsListenerPermit(identity, rule);
                filter.Weight = new Value { Type = 1, Data = new IntPtr(permit ? 15 : 14) };
                if (permit) filter.Action.Type = 0x1002; // soft permit for the configured listener image
            }
            Check(FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, IntPtr.Zero), "Add " + Rules[rule]);
        }
        finally { Marshal.FreeHGlobal(memory); }
    }

    private static bool ConditionMatches(Condition actual, Condition expected)
    {
        if (actual.Key != expected.Key || actual.Match != expected.Match || actual.Value.Type != expected.Value.Type) return false;
        IntPtr a = actual.Value.Data, b = expected.Value.Data;
        switch (actual.Value.Type)
        {
            case 1: return (byte)a.ToInt64() == (byte)b.ToInt64();
            case 2: return (ushort)a.ToInt64() == (ushort)b.ToInt64();
            case 3: return (uint)a.ToInt64() == (uint)b.ToInt64();
            case 12:
                if (a == IntPtr.Zero || b == IntPtr.Zero) return false;
                var left = (Blob)Marshal.PtrToStructure(a, typeof(Blob));
                var right = (Blob)Marshal.PtrToStructure(b, typeof(Blob));
                if (left.Size == 0 || left.Size != right.Size || left.Data == IntPtr.Zero || right.Data == IntPtr.Zero) return false;
                for (int i = 0; i < left.Size; i++) if (Marshal.ReadByte(left.Data, i) != Marshal.ReadByte(right.Data, i)) return false;
                return true;
            case 13:
                return a != IntPtr.Zero && b != IntPtr.Zero && new SecurityIdentifier(a).Equals(new SecurityIdentifier(b));
            default: return false;
        }
    }

    private static bool HasRules(IntPtr engine, string identity, Condition owner, ushort port)
    {
        var definition = Conditions(identity, owner, port);
        for (int i = 0; i < Count(identity); i++)
        {
            Guid key = Key(identity, i);
            IntPtr filter;
            uint result = FwpmFilterGetByKey0(engine, ref key, out filter);
            if (result == NotFound) return false;
            Check(result, "Read guard filter");
            try
            {
                var f = (Filter)Marshal.PtrToStructure(filter, typeof(Filter));
                bool allow = IsListenerPermit(identity, i);
                if (f.Sublayer != SublayerKey || (f.Flags & Persistent) == 0 || (f.Flags & 0x20) != 0 ||
                    f.Action.Type != (allow ? 0x1002u : Block) || f.Layer != Layer(identity, i) ||
                    (IsListener(identity) && (f.Weight.Type != 1 || f.Weight.Data.ToInt64() != (allow ? 15 : 14))) ||
                    f.ConditionCount != definition[i].Length || f.Conditions == IntPtr.Zero) return false;
                foreach (var required in definition[i])
                {
                    bool found = false;
                    for (int n = 0; n < f.ConditionCount; n++)
                    {
                        var actual = (Condition)Marshal.PtrToStructure(IntPtr.Add(f.Conditions, n * Marshal.SizeOf(typeof(Condition))), typeof(Condition));
                        if (ConditionMatches(actual, required)) { found = true; break; }
                    }
                    if (!found) return false;
                }
            }
            finally { FwpmFreeMemory0(ref filter); }
        }
        return true;
    }

    private static void RemoveRules(IntPtr engine, string identity)
    {
        for (int i = 0; i < Count(identity); i++)
        {
            Guid key = Key(identity, i);
            uint result = FwpmFilterDeleteByKey0(engine, ref key);
            if (result != NotFound) Check(result, "Remove guard filter");
        }
    }

    private static IntPtr Open()
    {
        IntPtr engine;
        Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out engine), "Open WFP engine");
        return engine;
    }

    private static void Transact(System.Action<IntPtr> operation)
    {
        IntPtr engine = Open();
        try
        {
            Check(FwpmTransactionBegin0(engine, 0), "Begin WFP transaction");
            try
            {
                operation(engine);
                Check(FwpmTransactionCommit0(engine), "Commit WFP transaction");
            }
            catch { FwpmTransactionAbort0(engine); throw; }
        }
        finally { FwpmEngineClose0(engine); }
    }

    private static Condition Match(Guid key, uint comparison, uint type, IntPtr data)
    {
        return new Condition { Key = key, Match = comparison, Value = new Value { Type = type, Data = data } };
    }

    private static Guid Key(string identity, int rule) { return Key(SublayerKey, identity, rule); }
    private static Guid Key(Guid layerKey, string identity, int rule)
    {
        using (SHA256 sha = SHA256.Create())
        {
            byte[] bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(layerKey + "|" + identity.ToUpperInvariant() + "|" + rule));
            Array.Resize(ref bytes, 16);
            return new Guid(bytes);
        }
    }

    private static void Check(uint result, string operation)
    {
        if (result != 0) throw new InvalidOperationException(operation + " failed (0x" + result.ToString("X8") + ")");
    }
}

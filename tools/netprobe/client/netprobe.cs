// Rapport netprobe client core. Compiled at runtime by netprobe.ps1 (Add-Type),
// so it must stay within C# 5 syntax (Windows PowerShell 5.1 / .NET Framework).
// Packet layout must match server/netprobe_server.py.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Rapport.NetProbe
{
    public class ProbeResult
    {
        public string Test;
        public int Sent;
        public int Received;
        public double LossPct;
        public double RttMin = double.NaN;
        public double RttP50 = double.NaN;
        public double RttP95 = double.NaN;
        public double RttMax = double.NaN;
        public double Jitter = double.NaN;

        public static ProbeResult Failed(string test)
        {
            var r = new ProbeResult();
            r.Test = test;
            r.LossPct = 100;
            return r;
        }
    }

    public static class Power
    {
        [DllImport("kernel32.dll")]
        static extern uint SetThreadExecutionState(uint flags);

        // ES_CONTINUOUS | ES_SYSTEM_REQUIRED: keep the machine from sleeping while we run.
        public static void KeepAwake() { SetThreadExecutionState(0x80000001); }
        public static void Release() { SetThreadExecutionState(0x80000000); }
    }

    public class Prober : IDisposable
    {
        public const int Hdr = 31;
        static readonly Stopwatch Clock = Stopwatch.StartNew();
        static readonly long Freq = Stopwatch.Frequency;

        readonly Socket sock;
        readonly byte[] token;
        readonly byte[] session;
        readonly byte role;
        readonly byte[] buf = new byte[2048];

        public Prober(string tokenText, string sessionText, char roleChar, string localBind)
        {
            token = Key8(tokenText);
            session = Key8(sessionText);
            role = (byte)roleChar;
            sock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            // SIO_UDP_CONNRESET off: otherwise an ICMP "port unreachable" makes the next receive throw.
            try { sock.IOControl(unchecked((int)0x9800000C), new byte[] { 0, 0, 0, 0 }, null); } catch { }
            sock.ReceiveBufferSize = 4 * 1024 * 1024;
            sock.SendBufferSize = 1024 * 1024;
            sock.Bind(new IPEndPoint(IPAddress.Parse(localBind), 0));
        }

        public void Dispose() { sock.Close(); }

        public static IPEndPoint Resolve(string host, int port)
        {
            IPAddress ip;
            if (IPAddress.TryParse(host, out ip)) return new IPEndPoint(ip, port);
            foreach (var a in Dns.GetHostAddresses(host))
                if (a.AddressFamily == AddressFamily.InterNetwork) return new IPEndPoint(a, port);
            throw new Exception("No IPv4 address for " + host);
        }

        static byte[] Key8(string text)
        {
            using (var sha = SHA256.Create())
            {
                var h = sha.ComputeHash(Encoding.UTF8.GetBytes(text));
                var k = new byte[8];
                Buffer.BlockCopy(h, 0, k, 0, 8);
                return k;
            }
        }

        static void PutU32(byte[] b, int o, uint v)
        {
            b[o] = (byte)(v >> 24); b[o + 1] = (byte)(v >> 16); b[o + 2] = (byte)(v >> 8); b[o + 3] = (byte)v;
        }

        static uint GetU32(byte[] b, int o)
        {
            return ((uint)b[o] << 24) | ((uint)b[o + 1] << 16) | ((uint)b[o + 2] << 8) | b[o + 3];
        }

        static void PutI64(byte[] b, int o, long v)
        {
            for (int i = 7; i >= 0; i--) { b[o + i] = (byte)v; v >>= 8; }
        }

        static long GetI64(byte[] b, int o)
        {
            long v = 0;
            for (int i = 0; i < 8; i++) v = (v << 8) | b[o + i];
            return v;
        }

        static bool Match(byte[] b, int o, byte[] key)
        {
            int diff = 0;
            for (int i = 0; i < key.Length; i++) diff |= b[o + i] ^ key[i];
            return diff == 0;
        }

        void Send(IPEndPoint to, char type, uint seq, int size)
        {
            var p = new byte[Math.Max(size, Hdr)];
            p[0] = (byte)type;
            p[1] = role;
            Buffer.BlockCopy(token, 0, p, 2, 8);
            Buffer.BlockCopy(session, 0, p, 10, 8);
            PutU32(p, 18, seq);
            PutI64(p, 22, Clock.ElapsedTicks);
            p[30] = 0;
            try { sock.SendTo(p, to); } catch (SocketException) { }
        }

        // Returns the packet length, 0 for an ignorable packet, -1 on timeout.
        int Recv(int waitUs, out IPEndPoint from)
        {
            from = null;
            if (!sock.Poll(waitUs, SelectMode.SelectRead)) return -1;
            EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
            int n;
            try { n = sock.ReceiveFrom(buf, ref ep); }
            catch (SocketException) { return 0; }
            from = (IPEndPoint)ep;
            if (n < Hdr || !Match(buf, 2, token) || !Match(buf, 10, session)) return 0;
            return n;
        }

        // Sends probes of `size` bytes at `pps` for `seconds`, measuring replies of the same type.
        public ProbeResult Probe(string test, IPEndPoint dest, char typeChar, int pps, int size, double seconds)
        {
            byte type = (byte)typeChar;
            long interval = Freq / pps;
            long start = Clock.ElapsedTicks;
            long end = start + (long)(seconds * Freq);
            long drainEnd = end + 2 * Freq;
            long next = start;
            uint seq = 0;
            var seen = new HashSet<uint>();
            var rtts = new List<double>();

            while (true)
            {
                long now = Clock.ElapsedTicks;
                if (now >= drainEnd) break;
                if (now < end && now >= next)
                {
                    Send(dest, typeChar, seq++, size);
                    next += interval;
                    if (next < now - 50 * interval) next = now; // never burst after a stall
                    continue;
                }
                long target = now < end ? next : drainEnd;
                int waitUs = (int)Math.Max(0, Math.Min((target - now) * 1000000 / Freq, 200000));
                IPEndPoint from;
                int n = Recv(waitUs, out from);
                if (n <= 0 || buf[0] != type || buf[30] != 1) continue;
                uint rs = GetU32(buf, 18);
                if (rs >= seq || !seen.Add(rs)) continue;
                rtts.Add((Clock.ElapsedTicks - GetI64(buf, 22)) * 1000.0 / Freq);
            }
            return Summarize(test, (int)seq, rtts);
        }

        static ProbeResult Summarize(string test, int sent, List<double> rtts)
        {
            var r = new ProbeResult();
            r.Test = test;
            r.Sent = sent;
            r.Received = rtts.Count;
            r.LossPct = sent == 0 ? 100 : 100.0 * (sent - rtts.Count) / sent;
            if (rtts.Count == 0) return r;
            double j = 0;
            for (int i = 1; i < rtts.Count; i++) j += Math.Abs(rtts[i] - rtts[i - 1]);
            r.Jitter = rtts.Count > 1 ? j / (rtts.Count - 1) : 0;
            var s = new List<double>(rtts);
            s.Sort();
            r.RttMin = s[0];
            r.RttMax = s[s.Count - 1];
            r.RttP50 = Pct(s, 0.50);
            r.RttP95 = Pct(s, 0.95);
            return r;
        }

        static double Pct(List<double> sorted, double p)
        {
            int i = (int)Math.Ceiling(p * sorted.Count) - 1;
            return sorted[Math.Max(0, i)];
        }

        // Registers with a server and waits until the other role has registered too.
        // Returns the peer's public address as seen by that server, or null on timeout.
        public IPEndPoint Rendezvous(IPEndPoint server, double timeoutSec)
        {
            long deadline = Clock.ElapsedTicks + (long)(timeoutSec * Freq);
            long nextHello = 0;
            while (Clock.ElapsedTicks < deadline)
            {
                long now = Clock.ElapsedTicks;
                if (now >= nextHello) { Send(server, 'H', 0, Hdr); nextHello = now + Freq / 2; }
                IPEndPoint from;
                int n = Recv(100000, out from);
                if (n <= 0 || buf[0] != (byte)'P' || !from.Address.Equals(server.Address)) continue;
                var parts = Encoding.ASCII.GetString(buf, Hdr, n - Hdr).Split(' ');
                IPAddress ip;
                int port;
                if (parts.Length == 2 && IPAddress.TryParse(parts[0], out ip) && int.TryParse(parts[1], out port))
                    return new IPEndPoint(ip, port);
            }
            return null;
        }

        // Initiator side of UDP hole punching. Returns the address the peer actually
        // answered from (may differ from the hint behind some NATs), or null.
        public IPEndPoint Punch(IPEndPoint peer, double timeoutSec)
        {
            long deadline = Clock.ElapsedTicks + (long)(timeoutSec * Freq);
            long nextK = 0, doneAt = -1;
            IPEndPoint got = null;
            while (true)
            {
                long now = Clock.ElapsedTicks;
                if (doneAt >= 0 && now >= doneAt) return got;
                if (doneAt < 0 && now >= deadline) return null;
                if (now >= nextK) { Send(got ?? peer, 'K', 0, Hdr); nextK = now + Freq / 5; }
                IPEndPoint from;
                int n = Recv(50000, out from);
                if (n <= 0 || buf[0] != (byte)'K' || buf[1] == role) continue;
                if (got == null) { got = from; doneAt = now + Freq; } // keep punching 1 s more
            }
        }

        // Responder side: punches toward the peer for the first 15 s, keeps its
        // registration fresh on every server, and reflects direct and relayed probes.
        public int Reflect(IPEndPoint peerHint, IPEndPoint[] servers, double seconds)
        {
            long start = Clock.ElapsedTicks;
            long deadline = start + (long)(seconds * Freq);
            long punchUntil = start + 15 * Freq;
            long nextK = 0, nextHello = 0;
            int reflected = 0;
            while (true)
            {
                long now = Clock.ElapsedTicks;
                if (now >= deadline) return reflected;
                if (peerHint != null && now < punchUntil && now >= nextK)
                {
                    Send(peerHint, 'K', 0, Hdr);
                    nextK = now + Freq / 5;
                }
                if (now >= nextHello)
                {
                    foreach (var s in servers) Send(s, 'H', 0, Hdr);
                    nextHello = now + 5 * Freq;
                }
                IPEndPoint from;
                int n = Recv(50000, out from);
                if (n <= 0 || buf[1] == role) continue;
                byte t = buf[0];
                if (t == (byte)'K')
                {
                    Send(from, 'K', 0, Hdr);
                }
                else if ((t == (byte)'D' || t == (byte)'R') && buf[30] == 0)
                {
                    buf[1] = role;
                    buf[30] = 1;
                    try { sock.SendTo(buf, 0, n, SocketFlags.None, from); reflected++; }
                    catch (SocketException) { }
                }
            }
        }
    }
}

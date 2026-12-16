using System;
using System.Collections.Generic;
using System.Threading;
using System.Windows.Forms;

namespace OsiSocketClient;

internal static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--demo-multi")
        {
            return RunConcurrentDemo(args.Length > 1 && int.TryParse(args[1], out int p) ? p : 9000);
        }

        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
        return 0;
    }

    /// <summary>
    /// מצב הדגמה ובדיקה של 3 לקוחות TCP מוצפנים במקביל על Threads נפרדים.
    /// </summary>
    private static int RunConcurrentDemo(int port)
    {
        Console.WriteLine($"[Demo] מפעיל 3 לקוחות TCP במקביל מול localhost:{port}...");
        int passed = 0;
        object counterLock = new();
        var threads = new List<Thread>();
        var barrier = new Barrier(3);

        for (int i = 1; i <= 3; i++)
        {
            int clientNum = i;
            var t = new Thread(() =>
            {
                using var svc = new SocketClientService();
                svc.OnLog += msg => Console.WriteLine($"[Client-{clientNum}] {msg}");

                if (!svc.Connect("localhost", port))
                {
                    barrier.SignalAndWait(2000);
                    return;
                }

                // מחכה שכל 3 הלקוחות יהיו מחוברים בו-זמנית לשרת
                barrier.SignalAndWait(5000);

                if (svc.SendPing())
                {
                    Thread.Sleep(400);
                    lock (counterLock) { passed++; }
                }

                // לקוח 3 מדגים ניתוק פתאומי (ללא LOGOUT מסודר)
                if (clientNum == 3)
                {
                    Console.WriteLine("[Client-3] מדמה ניתוק פתאומי...");
                    return;
                }

                svc.Disconnect();
            })
            {
                Name = $"DemoClientThread-{clientNum}"
            };
            threads.Add(t);
            t.Start();
        }

        foreach (var t in threads) t.Join();
        Console.WriteLine($"[Demo] הסתיים: {passed}/3 לקוחות תקשרו במקביל בהצלחה בהצפנת RSA+AES-GCM.");

        // בדיקת MITM: ניסיון התחברות עם טביעת אצבע שגויה חייב להידחות!
        Console.WriteLine("[Security Test] בודק דחיית חיבור במקרה של טביעת אצבע שרת שגויה (MITM)...");
        using var mitmClient = new SocketClientService();
        mitmClient.OnLog += msg => Console.WriteLine($"[MITM-Test] {msg}");
        string fakeFingerprint = new string('A', 64);
        bool mitmAccepted = mitmClient.Connect("localhost", port, fakeFingerprint);
        Console.WriteLine($"[Security Test] תוצאת חיבור MITM עם טביעת אצבע שגויה: {(mitmAccepted ? "FAIL (התחבר!)" : "PASS (נדחה כמצופה!)")}");

        return (passed == 3 && !mitmAccepted) ? 0 : 1;
    }
}

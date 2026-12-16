using System;
using System.Drawing;
using System.Windows.Forms;

namespace OsiSocketClient;

public sealed class MainForm : Form
{
    private readonly SocketClientService _client = new();

    private readonly TextBox _txtHost = new() { Text = "localhost", Width = 120 };
    private readonly TextBox _txtPort = new() { Text = "9000", Width = 60 };
    private readonly TextBox _txtFingerprint = new() { PlaceholderText = "טביעת אצבע SHA-256 של השרת", Width = 470, Font = new Font("Consolas", 8.5f) };
    private readonly Button _btnConnect = new() { Text = "התחבר מאומת", Width = 120, BackColor = Color.FromArgb(79, 70, 229), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
    private readonly Button _btnDisconnect = new() { Text = "התנתק", Width = 90, Enabled = false };
    private readonly Label _lblStatus = new() { Text = "● מנותק", ForeColor = Color.Crimson, AutoSize = true, Font = new Font("Segoe UI", 10, FontStyle.Bold) };

    private readonly TextBox _txtEmail = new() { PlaceholderText = "אימייל משתמש", Width = 210 };
    private readonly TextBox _txtPassword = new() { PlaceholderText = "סיסמה", Width = 160, UseSystemPasswordChar = true };
    private readonly Button _btnLogin = new() { Text = "הזדהה (LOGIN)", Width = 120, Enabled = false };

    private readonly TextBox _txtData = new() { Text = "Hello OSI Layers!", Width = 280 };
    private readonly Button _btnPing = new() { Text = "PING", Width = 80, Enabled = false };
    private readonly Button _btnStartSim = new() { Text = "START_SIM", Width = 100, Enabled = false };
    private readonly Button _btnSendPacket = new() { Text = "SEND_PACKET", Width = 120, Enabled = false, BackColor = Color.FromArgb(16, 185, 129), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };

    private readonly ListBox _logList = new() { Dock = DockStyle.Fill, Font = new Font("Consolas", 9.5f), RightToLeft = RightToLeft.No };

    public MainForm()
    {
        Text = "OSI Simulator - לקוח סוקטים TCP מוצפן (RSA + AES-GCM)";
        Width = 800;
        Height = 560;
        RightToLeft = RightToLeft.Yes;
        RightToLeftLayout = true;
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 9.5f);

        var topPanel = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 190, Padding = new Padding(12), FlowDirection = FlowDirection.TopDown, WrapContents = false };

        _txtFingerprint.Text = OsiNetworkCore.EncryptedChannel.TryLoadDefaultExpectedFingerprint() ?? "";

        var rowConn = new FlowLayoutPanel { Width = 760, Height = 40, WrapContents = false };
        rowConn.Controls.AddRange(new Control[]
        {
            new Label { Text = "שרת:", AutoSize = true, Margin = new Padding(4, 8, 4, 0) },
            _txtHost,
            new Label { Text = "פורט:", AutoSize = true, Margin = new Padding(8, 8, 4, 0) },
            _txtPort,
            _btnConnect,
            _btnDisconnect,
            _lblStatus
        });

        var rowPin = new FlowLayoutPanel { Width = 760, Height = 40, WrapContents = false };
        rowPin.Controls.AddRange(new Control[]
        {
            new Label { Text = "זהות שרת (SHA-256):", AutoSize = true, Margin = new Padding(4, 8, 4, 0) },
            _txtFingerprint
        });

        var rowAuth = new FlowLayoutPanel { Width = 760, Height = 40, WrapContents = false };
        rowAuth.Controls.AddRange(new Control[]
        {
            new Label { Text = "הזדהות:", AutoSize = true, Margin = new Padding(4, 8, 4, 0) },
            _txtEmail,
            _txtPassword,
            _btnLogin
        });

        var rowPacket = new FlowLayoutPanel { Width = 760, Height = 40, WrapContents = false };
        rowPacket.Controls.AddRange(new Control[]
        {
            new Label { Text = "מידע:", AutoSize = true, Margin = new Padding(4, 8, 4, 0) },
            _txtData,
            _btnPing,
            _btnStartSim,
            _btnSendPacket
        });

        topPanel.Controls.AddRange(new Control[] { rowConn, rowPin, rowAuth, rowPacket });
        Controls.Add(_logList);
        Controls.Add(topPanel);

        _btnConnect.Click += (_, _) =>
        {
            if (!int.TryParse(_txtPort.Text.Trim(), out int port) || port < 1 || port > 65535)
            {
                MessageBox.Show("נא להזין מספר פורט תקין (1-65535).", "שגיאה", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string host = _txtHost.Text.Trim();
            string fingerprint = _txtFingerprint.Text.Trim();
            _btnConnect.Enabled = false;
            _lblStatus.Text = "● מאמת ומתחבר...";
            _lblStatus.ForeColor = Color.DarkOrange;

            var connectThread = new System.Threading.Thread(() =>
            {
                bool ok = _client.Connect(host, port, fingerprint);
                if (!ok)
                {
                    RunOnUi(() =>
                    {
                        _btnConnect.Enabled = true;
                        _lblStatus.Text = "● מנותק";
                        _lblStatus.ForeColor = Color.Crimson;
                    });
                }
            })
            {
                IsBackground = true,
                Name = "UiConnectWorker"
            };
            connectThread.Start();
        };
        _btnDisconnect.Click += (_, _) => _client.Disconnect();
        _btnLogin.Click += (_, _) => _client.SendLogin(_txtEmail.Text, _txtPassword.Text);
        _btnPing.Click += (_, _) => _client.SendPing();
        _btnStartSim.Click += (_, _) => _client.SendStartSim(_txtData.Text);
        _btnSendPacket.Click += (_, _) => _client.SendPacket(_txtData.Text);

        _client.OnLog += line => RunOnUi(() =>
        {
            _logList.Items.Add(line);
            _logList.TopIndex = Math.Max(0, _logList.Items.Count - 1);
        });

        _client.OnConnectionChanged += connected => RunOnUi(() =>
        {
            _btnConnect.Enabled = !connected;
            _btnDisconnect.Enabled = connected;
            _btnLogin.Enabled = connected;
            _btnPing.Enabled = connected;
            _btnStartSim.Enabled = connected;
            _btnSendPacket.Enabled = connected;
            _lblStatus.Text = connected ? "● מחובר מוצפן (RSA + AES-GCM)" : "● מנותק";
            _lblStatus.ForeColor = connected ? Color.ForestGreen : Color.Crimson;
        });

        FormClosing += (_, _) => _client.Dispose();
    }

    private void RunOnUi(Action action)
    {
        if (IsDisposed || !IsHandleCreated) return;
        try { BeginInvoke(action); }
        catch { }
    }
}

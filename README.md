# OSI Simulator – מערכת סימולטור מודל השכבות

פרויקט גמר – התמחות סייבר (יב״2).  
המערכת בנויה משלושה פרויקטים ב-.NET 10:

- **`OsiNetworkCore/`** – ספרייה משותפת:
  - `MySocket` – מעטפת TCP מעל `System.Net.Sockets.Socket` עם DNS, מסגור אורך 4 בתים (`Big Endian`), `ReceiveExact`, מגבלת גודל `1MB` ו-Timeouts.
  - `EncryptedChannel` – לחיצת יד מאומתת עם `Client Nonce`, חתימת `RSA-PSS SHA-256`, `Server Fingerprint Pinning (SHA-256)`, החלפת מפתח `RSA-OAEP SHA-256`, והצפנת `AES-256-GCM` עם מונה רצף עולה בתוך ה-`AAD`.
  - `SocketProtocol` – פרוטוקול יישומי (`LOGIN`, `PING`, `START_SIM`, `SEND_PACKET`, `LAYER_RESULT`, `OK`, `ERROR`, `LOGOUT`) + `ReplayGuard`.
  - `OsiModel/` – מחלקת `Packet`, מחלקת בסיס מופשטת `OsiLayer` ו-7 מחלקות יורשות פולימורפיות (`ApplicationLayer` עד `PhysicalLayer`) המריצות `Encapsulate` ו-`Decapsulate`.
- **`MyLoginProject/`** – שרת ASP.NET Core (HTTPS `7261` / HTTP Redirect `5025`) + שרת TCP מקבילי `SocketServer` (פורט `9000`):
  - שכבת `Models/` (`User`, `DTOs`), שכבת `Data/` (`DatabaseContext`, `UserRepository`, `SimulationRepository`).
  - שכבת `Services/` (`AuthService`: BCrypt, קודים קריפטוגרפיים בני 6 ספרות, נעילה אטומית ו-Striped SemaphoreSlim למניעת שליחה כפולה).
  - פורטל לקוח (`wwwroot/client/`): הרשמה, אימות מייל, שחזור סיסמה ב-3 שלבים, סימולטור 7 שכבות ויזואלי, היסטוריית סימולציות ומצב מערכת חי.
  - פורטל מנהל (`wwwroot/admin/`): ניהול משתמשים, שינוי תפקיד, מחיקה, סטטיסטיקות וצפייה חיה בלקוחות TCP מחוברים.
- **`OsiSocketClient/`** – תוכנת לקוח WinForms ב-C# המתחברת ישירות לשרת ה-TCP בפורט `9000` עם `Keep-Alive PING` ומצב הדגמה מקביל (`--demo-multi`).

## דרישות מוקדמות
- **.NET 10 SDK** (`net10.0` + `net10.0-windows` להרצת WinForms)
- **PostgreSQL** (למשל גרסה 18) פועל על פורט `5432`

## הגדרת סודות (`dotnet user-secrets`)
אין סודות או סיסמאות בקוד. לפני הרצה ראשונה יש להגדיר:

```powershell
dotnet user-secrets set "DbConnectionString" "Host=localhost; Port=5432; Database=postgres; Username=osi_app; Password=<YOUR_PASSWORD>;" --project MyLoginProject
dotnet user-secrets set "BrevoEmail" "<SMTP_LOGIN>" --project MyLoginProject
dotnet user-secrets set "BrevoApiKey" "<SMTP_KEY>" --project MyLoginProject
dotnet user-secrets set "BrevoFromEmail" "<SENDER_EMAIL>" --project MyLoginProject
dotnet user-secrets set "InitialAdminEmail" "<ADMIN_EMAIL>" --project MyLoginProject
```

## הרצה

1. **בנייה מלאה:**
   ```powershell
   dotnet build yakovproject.slnx
   ```
2. **הפעלת השרת (HTTPS + TCP SocketServer):**
   ```powershell
   dotnet run --project MyLoginProject --launch-profile https
   ```
   - פורטל לקוח: `https://localhost:7261/client/login`
   - פורטל מנהל: `https://localhost:7261/admin/login`
   - שרת סוקטים TCP מוצפן: `localhost:9000`
3. **הפעלת לקוח ה-WinForms:**
   ```powershell
   dotnet run --project OsiSocketClient
   ```
   *(במחשב מרוחק יש להעתיק בדרך בטוחה את טביעת האצבע SHA-256 שמוצגת בלוג השרת או בקובץ `%LocalAppData%\OsiSimulator\server_fingerprint.txt` ולהזין אותה בשדה "זהות שרת" בלקוח).*
4. **הדגמת 3 לקוחות במקביל + בדיקת דחיית התחזות MITM:**
   ```powershell
   dotnet exec OsiSocketClient/bin/Debug/net10.0-windows/OsiSocketClient.dll --demo-multi 9000
   ```

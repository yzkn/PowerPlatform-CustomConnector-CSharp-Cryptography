// CryptConnector のスクリプト (.NET Standard 2.0)
//
// 暗号化 (Enc)は、いつも v2 の形式で行う。
//   暗号文の文字列: v2:<反復回数>:<ソルト>:<IV>:<暗号文>:<MAC> (ソルト以降は Base64)
//   鍵: PBKDF2-HMAC-SHA256(パスワード, ソルト, 反復回数) から、暗号化用と MAC 用の鍵を HMAC-SHA256 で別々に作る
//   暗号: AES-256-CBC (PKCS7)。MAC: HMAC-SHA256 ("v2:" から暗号文までの文字列全体が対象)
// 復号 (Dec)は、"v2:" で始まる暗号文を v2、それ以外を 1.0.0.0 の形式 (v1)として扱う。
public class Script : ScriptBase
{
    private const string Version = "v2";
    private const int Iterations = 600000;
    private const int MaxIterations = 1000000;
    private const int SaltSize = 16;
    private const int IvSize = 16;

    // 呼び出し元に理由を返してよい、入力の誤り
    private class InputException : Exception
    {
        public string Code { get; }
        public InputException(string code, string message) : base(message) { Code = code; }
    }

    public override async Task<HttpResponseMessage> ExecuteAsync()
    {
        try
        {
            var operationId = GetOperationId();
            if (operationId != "Enc" && operationId != "Dec")
            {
                throw new InputException("UnknownOperation", "対応していない操作です。");
            }

            var body = ParseBody(await Context.Request.Content.ReadAsStringAsync().ConfigureAwait(false));
            return Json(HttpStatusCode.OK, operationId == "Enc" ? Encrypt(body) : Decrypt(body));
        }
        catch (InputException e)
        {
            return Json(HttpStatusCode.BadRequest, new JObject
            {
                ["error"] = new JObject { ["code"] = e.Code, ["message"] = e.Message }
            });
        }
    }

    // リージョンによっては、操作 ID が Base64 で渡される
    private string GetOperationId()
    {
        var id = Context.OperationId;
        if (id == "Enc" || id == "Dec") return id;
        try { return Encoding.UTF8.GetString(Convert.FromBase64String(id)); }
        catch (FormatException) { return id; }
    }

    private HttpResponseMessage Json(HttpStatusCode status, JObject body)
    {
        var response = new HttpResponseMessage(status);
        response.Content = CreateJsonContent(body.ToString());
        return response;
    }

    private static JObject ParseBody(string text)
    {
        // JObject.Parse は、日時に見える文字列 (平文など)を日時に変えて書式を失うので、変換を止めて読む
        try
        {
            using (var reader = new Newtonsoft.Json.JsonTextReader(new System.IO.StringReader(text)) { DateParseHandling = Newtonsoft.Json.DateParseHandling.None })
            {
                return JObject.Load(reader);
            }
        }
        catch (Newtonsoft.Json.JsonException) { throw new InputException("InvalidBody", "本文が JSON のオブジェクトではありません。"); }
    }

    private static string Text(JObject body, string name)
    {
        var token = body[name];
        if (token == null || token.Type == JTokenType.Null) return "";
        if (token.Type == JTokenType.Object || token.Type == JTokenType.Array)
        {
            throw new InputException("InvalidBody", name + " は文字列で指定してください。");
        }
        return token.ToString();
    }

    private static string Required(JObject body, string name, string label)
    {
        var value = Text(body, name);
        if (value.Length == 0) throw new InputException("MissingParameter", label + " (" + name + ")を指定してください。");
        return value;
    }

    private static JObject Encrypt(JObject body)
    {
        var password = Required(body, "password", "パスワード");
        var plaintext = Required(body, "plaintext", "平文");

        var salt = RandomBytes(SaltSize);
        var iv = RandomBytes(IvSize);
        DeriveKeys(password, salt, Iterations, out var encryptionKey, out var macKey);

        byte[] cipher;
        using (var aes = CreateAes(encryptionKey, iv))
        using (var encryptor = aes.CreateEncryptor())
        {
            var plain = Encoding.UTF8.GetBytes(plaintext);
            cipher = encryptor.TransformFinalBlock(plain, 0, plain.Length);
        }

        var signed = string.Join(":", Version, Iterations.ToString(), Convert.ToBase64String(salt), Convert.ToBase64String(iv), Convert.ToBase64String(cipher));
        return new JObject
        {
            ["version"] = Version,
            ["salt"] = Convert.ToBase64String(salt),
            ["iv"] = Convert.ToBase64String(iv),
            ["encrypted"] = signed + ":" + Convert.ToBase64String(Hmac(macKey, Encoding.UTF8.GetBytes(signed)))
        };
    }

    private static JObject Decrypt(JObject body)
    {
        var password = Required(body, "password", "パスワード");
        var encrypted = Required(body, "encrypted", "暗号文").Trim();
        var isV2 = encrypted.StartsWith(Version + ":", StringComparison.Ordinal);
        return new JObject
        {
            ["version"] = isV2 ? Version : "v1",
            ["decrypted"] = isV2
                ? DecryptV2(password, encrypted)
                : DecryptV1(password, Required(body, "salt", "ソルト"), Required(body, "iv", "IV").Trim(), encrypted)
        };
    }

    private static string DecryptV2(string password, string encrypted)
    {
        var parts = encrypted.Split(':');
        if (parts.Length != 6 || !int.TryParse(parts[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var iterations) || iterations < 1 || iterations > MaxIterations)
        {
            throw new InputException("InvalidCiphertext", "暗号文の形式が正しくありません。");
        }
        var salt = FromBase64(parts[2], "暗号文");
        var iv = FromBase64(parts[3], "暗号文");
        var cipher = FromBase64(parts[4], "暗号文");
        var mac = FromBase64(parts[5], "暗号文");
        if (salt.Length != SaltSize || iv.Length != IvSize)
        {
            throw new InputException("InvalidCiphertext", "暗号文の形式が正しくありません。");
        }

        DeriveKeys(password, salt, iterations, out var encryptionKey, out var macKey);
        var signed = encrypted.Substring(0, encrypted.LastIndexOf(':'));
        if (!FixedTimeEquals(mac, Hmac(macKey, Encoding.UTF8.GetBytes(signed)))) throw DecryptionFailed();
        return DecryptAes(encryptionKey, iv, cipher);
    }

    // 1.0.0.0 の形式: PBKDF2-HMAC-SHA1 (反復 1000 回)の鍵、AES-256-CBC、改ざんの検知なし。復号だけに使う
    private static string DecryptV1(string password, string salt, string iv, string encrypted)
    {
        var saltBytes = Encoding.UTF8.GetBytes(salt);
        if (saltBytes.Length < 8) throw new InputException("InvalidSalt", "旧形式のソルトは 8 バイト以上で指定してください。");
        var ivBytes = FromBase64(iv, "IV");
        if (ivBytes.Length != IvSize) throw new InputException("InvalidIv", "IV の長さが正しくありません。");
        var cipher = FromBase64(encrypted, "暗号文");
        using (var deriveBytes = new System.Security.Cryptography.Rfc2898DeriveBytes(password, saltBytes, 1000))
        {
            return DecryptAes(deriveBytes.GetBytes(32), ivBytes, cipher);
        }
    }

    private static string DecryptAes(byte[] key, byte[] iv, byte[] cipher)
    {
        try
        {
            using (var aes = CreateAes(key, iv))
            using (var decryptor = aes.CreateDecryptor())
            {
                var plain = decryptor.TransformFinalBlock(cipher, 0, cipher.Length);
                return new UTF8Encoding(false, true).GetString(plain);
            }
        }
        catch (System.Security.Cryptography.CryptographicException) { throw DecryptionFailed(); }
        catch (ArgumentException) { throw DecryptionFailed(); } // 復号した結果が UTF-8 ではない
    }

    private static InputException DecryptionFailed()
    {
        return new InputException("DecryptionFailed", "復号できませんでした。パスワードが違うか、暗号文が壊れています。");
    }

    private static System.Security.Cryptography.Aes CreateAes(byte[] key, byte[] iv)
    {
        var aes = System.Security.Cryptography.Aes.Create();
        aes.Mode = System.Security.Cryptography.CipherMode.CBC;
        aes.Padding = System.Security.Cryptography.PaddingMode.PKCS7;
        aes.Key = key;
        aes.IV = iv;
        return aes;
    }

    private static void DeriveKeys(string password, byte[] salt, int iterations, out byte[] encryptionKey, out byte[] macKey)
    {
        var master = Pbkdf2Sha256(Encoding.UTF8.GetBytes(password), salt, iterations);
        encryptionKey = Hmac(master, Encoding.UTF8.GetBytes("CryptConnector/v2/encryption"));
        macKey = Hmac(master, Encoding.UTF8.GetBytes("CryptConnector/v2/mac"));
    }

    // .NET Standard 2.0 の Rfc2898DeriveBytes は SHA-1 だけなので、RFC 8018 の PBKDF2 の最初の 1 ブロック (32 バイト)を計算する
    private static byte[] Pbkdf2Sha256(byte[] password, byte[] salt, int iterations)
    {
        using (var hmac = new System.Security.Cryptography.HMACSHA256(password))
        {
            var block = new byte[salt.Length + 4];
            Buffer.BlockCopy(salt, 0, block, 0, salt.Length);
            block[block.Length - 1] = 1;
            var u = hmac.ComputeHash(block);
            var result = (byte[])u.Clone();
            for (var i = 1; i < iterations; i++)
            {
                u = hmac.ComputeHash(u);
                for (var j = 0; j < result.Length; j++) result[j] ^= u[j];
            }
            return result;
        }
    }

    private static byte[] Hmac(byte[] key, byte[] data)
    {
        using (var hmac = new System.Security.Cryptography.HMACSHA256(key)) return hmac.ComputeHash(data);
    }

    private static byte[] RandomBytes(int length)
    {
        var bytes = new byte[length];
        using (var random = System.Security.Cryptography.RandomNumberGenerator.Create()) random.GetBytes(bytes);
        return bytes;
    }

    private static byte[] FromBase64(string value, string label)
    {
        try { return Convert.FromBase64String(value); }
        catch (FormatException) { throw new InputException("InvalidBase64", label + "が Base64 ではありません。"); }
    }

    private static bool FixedTimeEquals(byte[] a, byte[] b)
    {
        if (a.Length != b.Length) return false;
        var difference = 0;
        for (var i = 0; i < a.Length; i++) difference |= a[i] ^ b[i];
        return difference == 0;
    }
}

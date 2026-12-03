# Secure Password Manager with Access Control

A local desktop password vault built in Java (Swing) with a MySQL backend accessed through JDBC.

- Login passwords are stored as SHA-256 digests.
- Stored website passwords are encrypted with AES-256-GCM.
- The AES key is derived from your master password with PBKDF2-HMAC-SHA256 (120,000 iterations) and is never stored.

This was built as a PBL project for Cryptography and Network Security. It is a learning project, not a production-ready password manager (see "Known limitations").

## Requirements

| Requirement | Notes |
| --- | --- |
| JDK 11 or newer | The code uses `String.isBlank()`, so Java 8 will not compile it |
| MySQL Server 8.x | Must be running on `localhost:3306` |
| MySQL Connector/J | The JDBC driver `.jar` (download from https://dev.mysql.com/downloads/connector/j/) |

## What you must edit before it will run

Open `Main.java` and find the `DBConnection` class near the top. Replace the two placeholders with your own MySQL login:

```java
private static final String DB_USER  = "<insert personal username here>";
private static final String PASSWORD = "<insert personal password here>";
```

For example, if your MySQL username is `root` and your password is `mypass`, they become `"root"` and `"mypass"`.

If your MySQL server is not on `localhost:3306`, also edit the `URL` line in the same class:

```java
private static final String URL = "jdbc:mysql://localhost:3306/password_manager?createDatabaseIfNotExist=true";
```

Do not commit your real credentials back to GitHub. If you plan to publish your own fork, keep the placeholders in the committed file, or read the values from environment variables instead.

## Database setup

None is needed. On first launch the app creates the `password_manager` database (through `createDatabaseIfNotExist=true`) and the `users` and `credentials` tables automatically. Your MySQL user only needs permission to create databases and tables.

## Build and run

Put `Main.java` and the Connector/J jar in the same folder. The examples below use `mysql-connector-j-8.x.x.jar`, so replace that with your jar's actual file name.

**Windows**
```
javac Main.java
java -cp ".;mysql-connector-j-8.x.x.jar" Main
```

**macOS / Linux**
```
javac Main.java
java -cp ".:mysql-connector-j-8.x.x.jar" Main
```

If you use an IDE (IntelliJ, Eclipse, VS Code), add the Connector/J jar to the project's libraries or classpath and run `Main`.

## Using the app

1. Click **Create Account**, enter a username and a master password of at least 6 characters, then sign in.
2. Use **+ Add Password** to store a credential. The **Generate** button creates a 16-character random password.
3. In the table you can **Show/Hide**, **Copy** (the clipboard clears after 20 seconds), **Edit**, or **Del** each entry.
4. **Settings** lets you change the master password, which re-encrypts every stored credential.

Remember your master password. It is the encryption key, so there is no recovery if you forget it.

## Troubleshooting

| Problem | Likely cause and fix |
| --- | --- |
| "Database connection failed" dialog at startup | MySQL is not running, or the username/password placeholders were not replaced |
| `ClassNotFoundException: com.mysql.cj.jdbc.Driver` | The Connector/J jar is missing from the classpath |
| `Access denied for user` | Wrong username or password in `DBConnection` |
| `isBlank()` compile error | JDK older than 11. Install JDK 11 or newer |
| Entries show `[unable to decrypt]` | The row was encrypted under a different master password, or the data was tampered with |

## Known limitations

- Account login passwords use unsalted SHA-256. A production system should use a per-user salt with bcrypt or Argon2.
- Edit and delete operations address a row by its credential ID without re-checking the owner.
- Database credentials are set in source code. Environment variables or a git-ignored config file would be safer.

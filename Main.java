import javax.swing.*;
import javax.swing.border.*;
import javax.swing.table.*;
import java.awt.*;
import java.awt.event.*;
import java.sql.*;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

class DS {
    static final Color BG_DEEP    = new Color(0x0D, 0x11, 0x17);
    static final Color BG_CARD    = new Color(0x15, 0x1C, 0x26);
    static final Color BG_INPUT   = new Color(0x1C, 0x25, 0x33);
    static final Color BG_ROW_ALT = new Color(0x18, 0x21, 0x2E);
    static final Color ACCENT     = new Color(0x00, 0xC2, 0xFF);
    static final Color ACCENT_DIM = new Color(0x00, 0x7A, 0xA3);
    static final Color DANGER     = new Color(0xFF, 0x4D, 0x6A);
    static final Color SUCCESS    = new Color(0x00, 0xE5, 0x96);
    static final Color WARNING    = new Color(0xFF, 0xA5, 0x00);
    static final Color TEXT_PRI   = new Color(0xE8, 0xEE, 0xF4);
    static final Color TEXT_SEC   = new Color(0x7A, 0x8D, 0xA0);
    static final Color BORDER     = new Color(0x22, 0x30, 0x42);
    static final Color NAV_ACTIVE = new Color(0x00, 0x3A, 0x52);

    static Font font(int style, float size) {
        return new Font("Segoe UI", style, (int) size);
    }
    static Font mono(float size) {
        Font f = new Font("Consolas", Font.PLAIN, (int) size);
        if (!f.getFamily().equals("Consolas"))
            f = new Font("Monospaced", Font.PLAIN, (int) size);
        return f;
    }
}

class DBConnection {
    private static final String URL      = "jdbc:mysql://localhost:3306/password_manager?createDatabaseIfNotExist=true";
    private static final String DB_USER  = "<insert personal username here>";
    private static final String PASSWORD = "<insert personal password here>";

    public static Connection getConnection() throws Exception {
        Class.forName("com.mysql.cj.jdbc.Driver");
        return DriverManager.getConnection(URL, DB_USER, PASSWORD);
    }

    public static void initSchema() throws Exception {
        try (Connection con = getConnection(); Statement st = con.createStatement()) {
            st.executeUpdate(
                "CREATE TABLE IF NOT EXISTS users (" +
                "  id       INT AUTO_INCREMENT PRIMARY KEY," +
                "  username VARCHAR(100) NOT NULL UNIQUE," +
                "  password VARCHAR(255) NOT NULL" +
                ")");
            st.executeUpdate(
                "CREATE TABLE IF NOT EXISTS credentials (" +
                "  id       INT AUTO_INCREMENT PRIMARY KEY," +
                "  user_id  INT  NOT NULL," +
                "  website  VARCHAR(255) NOT NULL," +
                "  username VARCHAR(255) NOT NULL," +
                "  password TEXT         NOT NULL," +
                "  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE" +
                ")");
        }
    }
}

class HashUtil {
    public static String hash(String input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] h = md.digest(input.getBytes("UTF-8"));
        return Base64.getEncoder().encodeToString(h);
    }
}

class EncryptionService {
    private static final int SALT_BYTES    = 16;
    private static final int GCM_IV_BYTES  = 12;
    private static final int GCM_TAG_BITS  = 128;
    private static final int PBKDF2_ITERS  = 120_000;
    private static final int KEY_BITS      = 256;

    private static SecretKeySpec deriveKey(char[] masterPassword, String website, byte[] randomSalt) {
        try {
            byte[] siteBytes = website.getBytes("UTF-8");
            byte[] combinedSalt = new byte[randomSalt.length + siteBytes.length];
            System.arraycopy(randomSalt, 0, combinedSalt, 0, randomSalt.length);
            System.arraycopy(siteBytes, 0, combinedSalt, randomSalt.length, siteBytes.length);

            SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            PBEKeySpec spec = new PBEKeySpec(masterPassword, combinedSalt, PBKDF2_ITERS, KEY_BITS);
            byte[] keyBytes = f.generateSecret(spec).getEncoded();
            return new SecretKeySpec(keyBytes, "AES");
        } catch (Exception e) {
            throw new RuntimeException("Key derivation failed", e);
        }
    }

    public static String encrypt(String data, char[] masterPassword, String website) {
        try {
            SecureRandom rnd = new SecureRandom();
            byte[] salt = new byte[SALT_BYTES];
            rnd.nextBytes(salt);
            byte[] iv = new byte[GCM_IV_BYTES];
            rnd.nextBytes(iv);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, deriveKey(masterPassword, website, salt),
                new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] cipherText = cipher.doFinal(data.getBytes("UTF-8"));

            byte[] combined = new byte[salt.length + iv.length + cipherText.length];
            System.arraycopy(salt, 0, combined, 0, salt.length);
            System.arraycopy(iv, 0, combined, salt.length, iv.length);
            System.arraycopy(cipherText, 0, combined, salt.length + iv.length, cipherText.length);
            return Base64.getEncoder().encodeToString(combined);
        } catch (Exception e) {
            throw new RuntimeException("Encryption failed", e);
        }
    }

    public static String decrypt(String data, char[] masterPassword, String website) {
        try {
            byte[] combined = Base64.getDecoder().decode(data);
            byte[] salt = new byte[SALT_BYTES];
            byte[] iv = new byte[GCM_IV_BYTES];
            byte[] cipherText = new byte[combined.length - SALT_BYTES - GCM_IV_BYTES];
            System.arraycopy(combined, 0, salt, 0, SALT_BYTES);
            System.arraycopy(combined, SALT_BYTES, iv, 0, GCM_IV_BYTES);
            System.arraycopy(combined, SALT_BYTES + GCM_IV_BYTES, cipherText, 0, cipherText.length);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, deriveKey(masterPassword, website, salt),
                new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] plain = cipher.doFinal(cipherText);
            return new String(plain, "UTF-8");
        } catch (Exception e) {
            throw new RuntimeException("Decryption failed - wrong master password or corrupted data", e);
        }
    }
}

class PasswordGenerator {
    private static final String LOWER   = "abcdefghijklmnopqrstuvwxyz";
    private static final String UPPER   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String DIGITS  = "0123456789";
    private static final String SYMBOLS = "!@#$%^&*()-_=+[]{}?";
    private static final SecureRandom RND = new SecureRandom();

    public static String generate(int length) {
        if (length < 8) length = 8;
        String all = LOWER + UPPER + DIGITS + SYMBOLS;
        char[] out = new char[length];
        out[0] = LOWER.charAt(RND.nextInt(LOWER.length()));
        out[1] = UPPER.charAt(RND.nextInt(UPPER.length()));
        out[2] = DIGITS.charAt(RND.nextInt(DIGITS.length()));
        out[3] = SYMBOLS.charAt(RND.nextInt(SYMBOLS.length()));
        for (int i = 4; i < length; i++) out[i] = all.charAt(RND.nextInt(all.length()));
        for (int i = out.length - 1; i > 0; i--) {
            int j = RND.nextInt(i + 1);
            char tmp = out[i]; out[i] = out[j]; out[j] = tmp;
        }
        return new String(out);
    }

    public static int score(String pwd) {
        if (pwd == null || pwd.isEmpty()) return 0;
        int classes = 0;
        if (pwd.chars().anyMatch(Character::isLowerCase)) classes++;
        if (pwd.chars().anyMatch(Character::isUpperCase)) classes++;
        if (pwd.chars().anyMatch(Character::isDigit)) classes++;
        if (pwd.chars().anyMatch(c -> !Character.isLetterOrDigit(c))) classes++;
        int lengthPoints = pwd.length() >= 16 ? 2 : (pwd.length() >= 10 ? 1 : 0);
        int score = Math.min(4, (classes - 1 < 0 ? 0 : classes - 1) + lengthPoints);
        if (pwd.length() < 6) score = 0;
        return score;
    }

    public static String label(int score) {
        switch (score) {
            case 0: return "Very Weak";
            case 1: return "Weak";
            case 2: return "Fair";
            case 3: return "Strong";
            default: return "Very Strong";
        }
    }

    public static Color color(int score) {
        switch (score) {
            case 0: return DS.DANGER;
            case 1: return DS.WARNING;
            case 2: return new Color(0xE5, 0xC8, 0x00);
            case 3: return DS.SUCCESS;
            default: return DS.ACCENT;
        }
    }
}

class Session {
    private char[] masterPassword;

    Session(char[] masterPassword) { this.masterPassword = masterPassword; }

    char[] getMasterPassword() { return masterPassword; }

    void setMasterPassword(char[] newPassword) {
        if (masterPassword != null) java.util.Arrays.fill(masterPassword, '\0');
        masterPassword = newPassword;
    }

    void clear() {
        if (masterPassword != null) java.util.Arrays.fill(masterPassword, '\0');
        masterPassword = null;
    }
}

class Credential {
    int id; String website, username, password;
    Credential(int id, String w, String u, String p) {
        this.id = id; website = w; username = u; password = p;
    }
}

class AuthService {
    public boolean register(String username, String password) {
        try {
            Connection con = DBConnection.getConnection();
            PreparedStatement ps = con.prepareStatement(
                "INSERT INTO users(username, password) VALUES (?, ?)");
            ps.setString(1, username);
            ps.setString(2, HashUtil.hash(password));
            return ps.executeUpdate() > 0;
        } catch (Exception e) { return false; }
    }

    public int login(String username, String password) {
        try {
            Connection con = DBConnection.getConnection();
            PreparedStatement ps = con.prepareStatement(
                "SELECT * FROM users WHERE username=? AND password=?");
            ps.setString(1, username);
            ps.setString(2, HashUtil.hash(password));
            ResultSet rs = ps.executeQuery();
            if (rs.next()) return rs.getInt("id");
        } catch (Exception e) { e.printStackTrace(); }
        return -1;
    }

    public boolean changePassword(int userId, String currentPassword, String newPassword) {
        try {
            Connection con = DBConnection.getConnection();
            PreparedStatement check = con.prepareStatement(
                "SELECT id FROM users WHERE id=? AND password=?");
            check.setInt(1, userId);
            check.setString(2, HashUtil.hash(currentPassword));
            if (!check.executeQuery().next()) return false;
            PreparedStatement upd = con.prepareStatement(
                "UPDATE users SET password=? WHERE id=?");
            upd.setString(1, HashUtil.hash(newPassword));
            upd.setInt(2, userId);
            return upd.executeUpdate() > 0;
        } catch (Exception e) { e.printStackTrace(); return false; }
    }
}

class CredentialService {
    ArrayList<Credential> list = new ArrayList<>();

    public void loadFromDB(int userId, char[] masterPassword) {
        list.clear();
        Thread t = new Thread(() -> {
            try {
                Connection con = DBConnection.getConnection();
                PreparedStatement ps = con.prepareStatement(
                    "SELECT * FROM credentials WHERE user_id=? ORDER BY website ASC");
                ps.setInt(1, userId);
                ResultSet rs = ps.executeQuery();
                while (rs.next()) {
                    String site = rs.getString("website");
                    String plainPwd;
                    try {
                        plainPwd = EncryptionService.decrypt(rs.getString("password"), masterPassword, site);
                    } catch (Exception decFail) {
                        plainPwd = "[unable to decrypt]";
                    }
                    list.add(new Credential(rs.getInt("id"), site,
                        rs.getString("username"), plainPwd));
                }
            } catch (Exception e) { e.printStackTrace(); }
        });
        t.start();
        try { t.join(); } catch (Exception ignored) {}
    }

    public void add(int userId, String website, String username, String password, char[] masterPassword) {
        new Thread(() -> {
            try {
                Connection con = DBConnection.getConnection();
                PreparedStatement ps = con.prepareStatement(
                    "INSERT INTO credentials(user_id,website,username,password) VALUES(?,?,?,?)");
                ps.setInt(1, userId); ps.setString(2, website);
                ps.setString(3, username);
                ps.setString(4, EncryptionService.encrypt(password, masterPassword, website));
                ps.executeUpdate();
            } catch (Exception e) { e.printStackTrace(); }
        }).start();
    }

    public boolean update(int id, String website, String username, String password, char[] masterPassword) {
        try {
            Connection con = DBConnection.getConnection();
            PreparedStatement ps = con.prepareStatement(
                "UPDATE credentials SET website=?, username=?, password=? WHERE id=?");
            ps.setString(1, website);
            ps.setString(2, username);
            ps.setString(3, EncryptionService.encrypt(password, masterPassword, website));
            ps.setInt(4, id);
            return ps.executeUpdate() > 0;
        } catch (Exception e) { e.printStackTrace(); return false; }
    }

    public void delete(int id) {
        try {
            Connection con = DBConnection.getConnection();
            PreparedStatement ps = con.prepareStatement("DELETE FROM credentials WHERE id=?");
            ps.setInt(1, id); ps.executeUpdate();
        } catch (Exception e) { e.printStackTrace(); }
    }

    public boolean reencryptAll(int userId, char[] oldMasterPassword, char[] newMasterPassword) {
        try (Connection con = DBConnection.getConnection()) {
            PreparedStatement sel = con.prepareStatement(
                "SELECT id, website, password FROM credentials WHERE user_id=?");
            sel.setInt(1, userId);
            ResultSet rs = sel.executeQuery();

            ArrayList<int[]> ids = new ArrayList<>();
            ArrayList<String> newBlobs = new ArrayList<>();
            ArrayList<Integer> rowIds = new ArrayList<>();
            while (rs.next()) {
                String site = rs.getString("website");
                String plain = EncryptionService.decrypt(rs.getString("password"), oldMasterPassword, site);
                String reEncrypted = EncryptionService.encrypt(plain, newMasterPassword, site);
                rowIds.add(rs.getInt("id"));
                newBlobs.add(reEncrypted);
            }

            PreparedStatement upd = con.prepareStatement(
                "UPDATE credentials SET password=? WHERE id=?");
            for (int i = 0; i < rowIds.size(); i++) {
                upd.setString(1, newBlobs.get(i));
                upd.setInt(2, rowIds.get(i));
                upd.addBatch();
            }
            upd.executeBatch();
            return true;
        } catch (Exception e) {
            e.printStackTrace();
            return false;
        }
    }
}

class CardPanel extends JPanel {
    private int arc; private Color bg; private boolean border;
    CardPanel(int arc, Color bg, boolean border) {
        this.arc = arc; this.bg = bg; this.border = border;
        setOpaque(false);
    }
    @Override protected void paintComponent(Graphics g) {
        Graphics2D g2 = (Graphics2D) g.create();
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setColor(bg);
        g2.fillRoundRect(0, 0, getWidth(), getHeight(), arc, arc);
        if (border) {
            g2.setColor(DS.BORDER);
            g2.setStroke(new BasicStroke(1f));
            g2.drawRoundRect(0, 0, getWidth()-1, getHeight()-1, arc, arc);
        }
        g2.dispose();
    }
}

class StyledField extends JTextField {
    StyledField(int cols) {
        super(cols);
        setFont(DS.font(Font.PLAIN, 14));
        setForeground(DS.TEXT_PRI); setBackground(DS.BG_INPUT); setCaretColor(DS.ACCENT);
        setBorder(BorderFactory.createCompoundBorder(
            new LineBorder(DS.BORDER, 1, true),
            BorderFactory.createEmptyBorder(8, 12, 8, 12)));
        setOpaque(false);
    }
    @Override protected void paintComponent(Graphics g) {
        Graphics2D g2 = (Graphics2D) g.create();
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setColor(DS.BG_INPUT);
        g2.fillRoundRect(0, 0, getWidth(), getHeight(), 8, 8);
        g2.dispose();
        super.paintComponent(g);
    }
}

class StyledPassField extends JPasswordField {
    StyledPassField(int cols) {
        super(cols);
        setFont(DS.font(Font.PLAIN, 14));
        setForeground(DS.TEXT_PRI); setBackground(DS.BG_INPUT); setCaretColor(DS.ACCENT);
        setBorder(BorderFactory.createCompoundBorder(
            new LineBorder(DS.BORDER, 1, true),
            BorderFactory.createEmptyBorder(8, 12, 8, 12)));
        setOpaque(false);
    }
    @Override protected void paintComponent(Graphics g) {
        Graphics2D g2 = (Graphics2D) g.create();
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setColor(DS.BG_INPUT);
        g2.fillRoundRect(0, 0, getWidth(), getHeight(), 8, 8);
        g2.dispose();
        super.paintComponent(g);
    }
}

class StyledButton extends JButton {
    private Color base, hover; private boolean hovered;
    StyledButton(String text, Color base, Color hover) {
        super(text); this.base = base; this.hover = hover;
        setFont(DS.font(Font.BOLD, 13)); setForeground(Color.WHITE);
        setFocusPainted(false); setBorderPainted(false); setContentAreaFilled(false);
        setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        setMargin(new Insets(10, 20, 10, 20));
        addMouseListener(new MouseAdapter() {
            public void mouseEntered(MouseEvent e) { hovered = true;  repaint(); }
            public void mouseExited (MouseEvent e) { hovered = false; repaint(); }
        });
    }
    @Override protected void paintComponent(Graphics g) {
        Graphics2D g2 = (Graphics2D) g.create();
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setColor(hovered ? hover : base);
        g2.fillRoundRect(0, 0, getWidth(), getHeight(), 8, 8);
        super.paintComponent(g); g2.dispose();
    }
}

class FieldLabel extends JLabel {
    FieldLabel(String text) {
        super(text);
        setFont(DS.font(Font.BOLD, 11)); setForeground(DS.TEXT_SEC);
    }
}

class SearchField extends JTextField {
    private final String hint;
    SearchField(String hint, int cols) {
        super(cols);
        this.hint = hint;
        setFont(DS.font(Font.PLAIN, 13));
        setForeground(DS.TEXT_PRI); setBackground(DS.BG_INPUT); setCaretColor(DS.ACCENT);
        setBorder(BorderFactory.createCompoundBorder(
            new LineBorder(DS.BORDER, 1, true),
            BorderFactory.createEmptyBorder(7, 12, 7, 12)));
        setOpaque(false);
    }
    @Override protected void paintComponent(Graphics g) {
        Graphics2D g2 = (Graphics2D) g.create();
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setColor(DS.BG_INPUT);
        g2.fillRoundRect(0, 0, getWidth(), getHeight(), 8, 8);
        g2.dispose();
        super.paintComponent(g);
        if (getText().isEmpty() && !isFocusOwner()) {
            Graphics2D g3 = (Graphics2D) g.create();
            g3.setFont(DS.font(Font.PLAIN, 13));
            g3.setColor(DS.TEXT_SEC);
            Insets ins = getInsets();
            FontMetrics fm = g3.getFontMetrics();
            g3.drawString(hint, ins.left, (getHeight() + fm.getAscent() - fm.getDescent()) / 2);
            g3.dispose();
        }
    }
}

class NavItem extends JPanel {
    private boolean active;
    private JLabel iconLbl, textLbl;

    NavItem(String icon, String label) {
        setLayout(new BorderLayout());
        setOpaque(false);
        setMaximumSize(new Dimension(Integer.MAX_VALUE, 44));
        setPreferredSize(new Dimension(186, 44));
        setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));

        JPanel inner = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        inner.setOpaque(false);

        iconLbl = new JLabel(icon);
        iconLbl.setFont(new Font("Dialog", Font.PLAIN, 16));
        iconLbl.setForeground(DS.TEXT_SEC);

        textLbl = new JLabel(label);
        textLbl.setFont(DS.font(Font.PLAIN, 13));
        textLbl.setForeground(DS.TEXT_SEC);

        inner.add(iconLbl); inner.add(textLbl);
        setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        add(inner, BorderLayout.CENTER);
    }

    void setActive(boolean a) {
        active = a;
        iconLbl.setForeground(a ? DS.ACCENT : DS.TEXT_SEC);
        textLbl.setForeground(a ? DS.TEXT_PRI : DS.TEXT_SEC);
        textLbl.setFont(DS.font(a ? Font.BOLD : Font.PLAIN, 13));
        repaint();
    }

    @Override protected void paintComponent(Graphics g) {
        if (active) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(DS.NAV_ACTIVE);
            g2.fillRoundRect(0, 0, getWidth(), getHeight(), 8, 8);
            g2.setColor(DS.ACCENT);
            g2.fillRoundRect(0, 6, 3, getHeight()-12, 3, 3);
            g2.dispose();
        }
        super.paintComponent(g);
    }
}

class CredentialTableModel extends DefaultTableModel {
    static final int COL_WEBSITE=0, COL_USERNAME=1, COL_PASSWORD=2, COL_ACTIONS=3;
    CredentialTableModel() {
        super(new String[]{"Website / App","Username","Password","Actions"}, 0);
    }
    void addCredential(Credential c) {
        addRow(new Object[]{c.website, c.username, c.password, "ACTIONS"});
    }
    @Override public boolean isCellEditable(int row, int col) { return col == COL_ACTIONS; }
    @Override public Class<?> getColumnClass(int col) { return String.class; }
}

class LoginFrame extends JFrame {
    LoginFrame() {
        setTitle("Vault — Password Manager");
        setDefaultCloseOperation(EXIT_ON_CLOSE);

        JPanel root = new JPanel(new BorderLayout()) {
            @Override protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g;
                g2.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
                g2.setPaint(new GradientPaint(0, 0, DS.BG_DEEP,
                    getWidth(), getHeight(), new Color(0x0A,0x14,0x20)));
                g2.fillRect(0, 0, getWidth(), getHeight());
            }
        };
        root.setBorder(BorderFactory.createEmptyBorder(48, 48, 48, 48));
        setContentPane(root);

        JPanel header = new JPanel();
        header.setOpaque(false);
        header.setLayout(new BoxLayout(header, BoxLayout.Y_AXIS));

        JLabel iconLbl = new JLabel("*");
        iconLbl.setFont(DS.font(Font.BOLD, 36)); iconLbl.setForeground(DS.ACCENT);
        iconLbl.setAlignmentX(Component.CENTER_ALIGNMENT);
        try {
            Font ef = new Font("Segoe UI Emoji", Font.PLAIN, 40);
            if (ef.canDisplay('\uD83D')) { iconLbl.setFont(ef); iconLbl.setText("\uD83D\uDD10"); }
        } catch (Exception ignored) {}

        JLabel titleLbl = new JLabel("Vault");
        titleLbl.setFont(DS.font(Font.BOLD, 32)); titleLbl.setForeground(DS.TEXT_PRI);
        titleLbl.setAlignmentX(Component.CENTER_ALIGNMENT);

        JLabel subLbl = new JLabel("Secure Password Manager");
        subLbl.setFont(DS.font(Font.PLAIN, 13)); subLbl.setForeground(DS.TEXT_SEC);
        subLbl.setAlignmentX(Component.CENTER_ALIGNMENT);

        header.add(iconLbl);
        header.add(Box.createVerticalStrut(8));
        header.add(titleLbl);
        header.add(Box.createVerticalStrut(4));
        header.add(subLbl);
        header.add(Box.createVerticalStrut(32));
        root.add(header, BorderLayout.NORTH);

        CardPanel card = new CardPanel(16, DS.BG_CARD, true);
        card.setLayout(new GridBagLayout());
        card.setBorder(BorderFactory.createEmptyBorder(28, 28, 28, 28));

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.insets = new Insets(4, 0, 4, 0);
        gbc.weightx = 1.0; gbc.gridx = 0; gbc.gridy = 0;

        StyledField userField = new StyledField(22);
        StyledPassField passField = new StyledPassField(22);

        card.add(new FieldLabel("USERNAME"), gbc); gbc.gridy++;
        card.add(userField, gbc); gbc.gridy++;
        card.add(Box.createVerticalStrut(10), gbc); gbc.gridy++;
        card.add(new FieldLabel("MASTER PASSWORD"), gbc); gbc.gridy++;
        card.add(passField, gbc); gbc.gridy++;
        card.add(Box.createVerticalStrut(18), gbc); gbc.gridy++;

        StyledButton loginBtn = new StyledButton("Sign In", DS.ACCENT_DIM, DS.ACCENT);
        StyledButton regBtn   = new StyledButton("Create Account", DS.BG_INPUT, new Color(0x22,0x30,0x42));
        regBtn.setForeground(DS.TEXT_SEC);

        card.add(loginBtn, gbc); gbc.gridy++;
        card.add(Box.createVerticalStrut(8), gbc); gbc.gridy++;
        card.add(regBtn, gbc);
        root.add(card, BorderLayout.CENTER);

        JLabel footer = new JLabel("All credentials are encrypted locally", SwingConstants.CENTER);
        footer.setFont(DS.font(Font.PLAIN, 11)); footer.setForeground(DS.TEXT_SEC);
        footer.setBorder(BorderFactory.createEmptyBorder(18, 0, 0, 0));
        root.add(footer, BorderLayout.SOUTH);

        AuthService auth = new AuthService();

        loginBtn.addActionListener(e -> {
            char[] typedPassword = passField.getPassword();
            int id = auth.login(userField.getText(), new String(typedPassword));
            if (id != -1) {
                new DashboardFrame(id, userField.getText(), new Session(typedPassword));
                dispose();
            } else {
                java.util.Arrays.fill(typedPassword, '\0');
                JOptionPane.showMessageDialog(this,
                    "Invalid username or password.", "Login Failed", JOptionPane.ERROR_MESSAGE);
            }
        });

        passField.addActionListener(e -> loginBtn.doClick());

        regBtn.addActionListener(e -> {
            if (userField.getText().isBlank()) {
                JOptionPane.showMessageDialog(this,
                    "Please enter a username.", "Validation", JOptionPane.WARNING_MESSAGE);
                return;
            }
            if (new String(passField.getPassword()).length() < 6) {
                JOptionPane.showMessageDialog(this,
                    "Password must be at least 6 characters.", "Validation", JOptionPane.WARNING_MESSAGE);
                return;
            }
            if (auth.register(userField.getText(), new String(passField.getPassword())))
                JOptionPane.showMessageDialog(this,
                    "Account created! You can now sign in.", "Success", JOptionPane.INFORMATION_MESSAGE);
            else
                JOptionPane.showMessageDialog(this,
                    "Username already taken.", "Error", JOptionPane.ERROR_MESSAGE);
        });

        pack();
        setMinimumSize(new Dimension(420, getHeight()));
        setLocationRelativeTo(null);
        setVisible(true);
    }
}

class DashboardFrame extends JFrame {

    private CredentialService service = new CredentialService();
    private CredentialTableModel tableModel;
    private ArrayList<Credential> displayList   = new ArrayList<>();
    private ArrayList<Credential> allCredentials = new ArrayList<>();
    private HashSet<Integer> revealedRows = new HashSet<>();
    private int userId;
    private JLabel countLbl;
    private final Session session;
    Session getSession() { return session; }

    private static final String PAGE_PASSWORDS = "PASSWORDS";
    private static final String PAGE_SETTINGS  = "SETTINGS";

    DashboardFrame(int userId, String username, Session session) {
        this.userId = userId;
        this.session = session;
        setTitle("Vault — Dashboard");
        setDefaultCloseOperation(EXIT_ON_CLOSE);

        JPanel root = new JPanel(new BorderLayout());
        root.setBackground(DS.BG_DEEP);
        setContentPane(root);

        JPanel sidebar = new JPanel() {
            @Override protected void paintComponent(Graphics g) {
                g.setColor(DS.BG_CARD); g.fillRect(0, 0, getWidth(), getHeight());
                g.setColor(DS.BORDER);  g.fillRect(getWidth()-1, 0, 1, getHeight());
            }
        };
        sidebar.setLayout(new BoxLayout(sidebar, BoxLayout.Y_AXIS));
        sidebar.setPreferredSize(new Dimension(210, 0));
        sidebar.setBorder(BorderFactory.createEmptyBorder(24, 12, 24, 12));

        JLabel logoLbl = new JLabel("  Vault");
        logoLbl.setFont(DS.font(Font.BOLD, 18)); logoLbl.setForeground(DS.TEXT_PRI);
        logoLbl.setAlignmentX(Component.LEFT_ALIGNMENT);

        JLabel userLbl = new JLabel("  @" + username);
        userLbl.setFont(DS.font(Font.PLAIN, 12)); userLbl.setForeground(DS.TEXT_SEC);
        userLbl.setAlignmentX(Component.LEFT_ALIGNMENT);

        JSeparator sep = new JSeparator();
        sep.setForeground(DS.BORDER); sep.setBackground(DS.BORDER);
        sep.setMaximumSize(new Dimension(Integer.MAX_VALUE, 1));
        sep.setAlignmentX(Component.LEFT_ALIGNMENT);

        JLabel menuHdr = new JLabel("  NAVIGATION");
        menuHdr.setFont(DS.font(Font.BOLD, 10)); menuHdr.setForeground(DS.TEXT_SEC);
        menuHdr.setAlignmentX(Component.LEFT_ALIGNMENT);

        NavItem navPasswords = new NavItem("[*]", "My Passwords");
        NavItem navSettings  = new NavItem("[=]", "Settings");
        navPasswords.setAlignmentX(Component.LEFT_ALIGNMENT);
        navSettings.setAlignmentX(Component.LEFT_ALIGNMENT);

        sidebar.add(logoLbl);
        sidebar.add(Box.createVerticalStrut(4));
        sidebar.add(userLbl);
        sidebar.add(Box.createVerticalStrut(16));
        sidebar.add(sep);
        sidebar.add(Box.createVerticalStrut(16));
        sidebar.add(menuHdr);
        sidebar.add(Box.createVerticalStrut(8));
        sidebar.add(navPasswords);
        sidebar.add(Box.createVerticalStrut(4));
        sidebar.add(navSettings);
        sidebar.add(Box.createVerticalGlue());

        StyledButton logoutBtn = new StyledButton("Sign Out", new Color(0x3A,0x10,0x18), DS.DANGER);
        logoutBtn.setAlignmentX(Component.LEFT_ALIGNMENT);
        logoutBtn.setMaximumSize(new Dimension(186, 36));
        logoutBtn.addActionListener(e -> { session.clear(); new LoginFrame(); dispose(); });
        sidebar.add(logoutBtn);

        CardLayout cards = new CardLayout();
        JPanel mainArea = new JPanel(cards);
        mainArea.setBackground(DS.BG_DEEP);

        JPanel pwPage       = buildPasswordsPage();
        JPanel settingsPage = buildSettingsPage();

        mainArea.add(pwPage,       PAGE_PASSWORDS);
        mainArea.add(settingsPage, PAGE_SETTINGS);

        navPasswords.setActive(true);
        navPasswords.addMouseListener(new MouseAdapter() {
            public void mouseClicked(MouseEvent e) {
                cards.show(mainArea, PAGE_PASSWORDS);
                navPasswords.setActive(true); navSettings.setActive(false);
            }
        });
        navSettings.addMouseListener(new MouseAdapter() {
            public void mouseClicked(MouseEvent e) {
                cards.show(mainArea, PAGE_SETTINGS);
                navSettings.setActive(true); navPasswords.setActive(false);
            }
        });

        root.add(sidebar,  BorderLayout.WEST);
        root.add(mainArea, BorderLayout.CENTER);

        loadData();
        setSize(920, 600);
        setMinimumSize(new Dimension(760, 480));
        setLocationRelativeTo(null);
        setVisible(true);
    }

    private JPanel buildPasswordsPage() {
        JPanel page = new JPanel(new BorderLayout());
        page.setOpaque(false);
        page.setBorder(BorderFactory.createEmptyBorder(28, 28, 20, 28));

        JPanel topbar = new JPanel(new BorderLayout());
        topbar.setOpaque(false);
        topbar.setBorder(BorderFactory.createEmptyBorder(0, 0, 12, 0));

        JPanel titleArea = new JPanel();
        titleArea.setOpaque(false);
        titleArea.setLayout(new BoxLayout(titleArea, BoxLayout.Y_AXIS));

        JLabel pageTitle = new JLabel("My Passwords");
        pageTitle.setFont(DS.font(Font.BOLD, 22)); pageTitle.setForeground(DS.TEXT_PRI);

        countLbl = new JLabel("0 entries");
        countLbl.setFont(DS.font(Font.PLAIN, 12)); countLbl.setForeground(DS.TEXT_SEC);

        titleArea.add(pageTitle);
        titleArea.add(Box.createVerticalStrut(2));
        titleArea.add(countLbl);
        topbar.add(titleArea, BorderLayout.WEST);

        StyledButton addBtn = new StyledButton("+ Add Password", DS.ACCENT_DIM, DS.ACCENT);
        addBtn.setPreferredSize(new Dimension(155, 36));
        topbar.add(addBtn, BorderLayout.EAST);
        page.add(topbar, BorderLayout.NORTH);

        JPanel searchBar = new JPanel(new BorderLayout());
        searchBar.setOpaque(false);
        searchBar.setBorder(BorderFactory.createEmptyBorder(0, 0, 10, 0));

        SearchField searchField = new SearchField("Search by website or username...", 30);
        searchBar.add(searchField, BorderLayout.CENTER);

        StyledButton clearBtn = new StyledButton("x", DS.BG_INPUT, new Color(0x22,0x30,0x42));
        clearBtn.setForeground(DS.TEXT_SEC);
        clearBtn.setPreferredSize(new Dimension(36, 34));
        clearBtn.setMargin(new Insets(4, 4, 4, 4));
        clearBtn.setFont(DS.font(Font.BOLD, 11));
        searchBar.add(clearBtn, BorderLayout.EAST);

        JPanel northPanel = new JPanel(new BorderLayout());
        northPanel.setOpaque(false);
        northPanel.add(topbar,    BorderLayout.NORTH);
        northPanel.add(searchBar, BorderLayout.CENTER);
        page.add(northPanel, BorderLayout.NORTH);

        tableModel = new CredentialTableModel();
        JTable table = new JTable(tableModel) {
            @Override public Component prepareRenderer(TableCellRenderer r, int row, int col) {
                Component c = super.prepareRenderer(r, row, col);
                if (!isRowSelected(row))
                    c.setBackground(row % 2 == 0 ? DS.BG_CARD : DS.BG_ROW_ALT);
                else
                    c.setBackground(new Color(0x00,0x4D,0x6E));
                c.setForeground(DS.TEXT_PRI);
                return c;
            }
        };
        table.setFont(DS.font(Font.PLAIN, 13));
        table.setRowHeight(44);
        table.setShowGrid(false);
        table.setIntercellSpacing(new Dimension(0, 0));
        table.setBackground(DS.BG_CARD);
        table.setSelectionBackground(new Color(0x00,0x4D,0x6E));
        table.setSelectionForeground(DS.TEXT_PRI);
        table.setFocusable(false);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_ALL_COLUMNS);

        JTableHeader hdr = table.getTableHeader();
        hdr.setFont(DS.font(Font.BOLD, 11));
        hdr.setBackground(DS.BG_DEEP); hdr.setForeground(DS.TEXT_SEC);
        hdr.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, DS.BORDER));
        hdr.setPreferredSize(new Dimension(0, 36));
        hdr.setReorderingAllowed(false);
        ((DefaultTableCellRenderer)hdr.getDefaultRenderer())
            .setHorizontalAlignment(SwingConstants.LEFT);

        table.getColumnModel().getColumn(CredentialTableModel.COL_WEBSITE).setPreferredWidth(200);
        table.getColumnModel().getColumn(CredentialTableModel.COL_USERNAME).setPreferredWidth(180);
        table.getColumnModel().getColumn(CredentialTableModel.COL_PASSWORD).setPreferredWidth(160);
        table.getColumnModel().getColumn(CredentialTableModel.COL_ACTIONS).setPreferredWidth(210);
        table.getColumnModel().getColumn(CredentialTableModel.COL_ACTIONS).setMaxWidth(220);

        table.getColumnModel().getColumn(CredentialTableModel.COL_PASSWORD)
            .setCellRenderer(new DefaultTableCellRenderer() {
                { setFont(DS.mono(14)); }
                @Override public Component getTableCellRendererComponent(
                        JTable t, Object v, boolean sel, boolean foc, int r, int c) {
                    boolean shown = revealedRows.contains(r);
                    super.getTableCellRendererComponent(t,
                        shown ? (v == null ? "" : v.toString()) : "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022",
                        sel, foc, r, c);
                    setForeground(shown ? DS.TEXT_PRI : DS.TEXT_SEC);
                    setBackground(sel ? new Color(0x00,0x4D,0x6E) : (r%2==0 ? DS.BG_CARD : DS.BG_ROW_ALT));
                    return this;
                }
            });

        class ActionsPanel extends JPanel {
            StyledButton revealBtn, copyBtn, editBtn, deleteBtn;
            ActionsPanel(boolean shown) {
                setLayout(new FlowLayout(FlowLayout.CENTER, 3, 6));
                setOpaque(false);

                revealBtn = new StyledButton(shown ? "Hide" : "Show",
                    shown ? new Color(0x2A,0x18,0x05) : DS.BG_INPUT,
                    shown ? new Color(0xE5,0x7A,0x00) : new Color(0x22,0x30,0x42));
                revealBtn.setFont(DS.font(Font.BOLD, 10));
                revealBtn.setForeground(shown ? new Color(0xFF,0xA5,0x00) : DS.TEXT_SEC);
                revealBtn.setMargin(new Insets(3, 6, 3, 6));

                copyBtn = new StyledButton("Copy", new Color(0x05,0x22,0x2A), new Color(0x00,0x7A,0xA3));
                copyBtn.setFont(DS.font(Font.BOLD, 10));
                copyBtn.setForeground(DS.ACCENT);
                copyBtn.setMargin(new Insets(3, 6, 3, 6));

                editBtn = new StyledButton("Edit", DS.BG_INPUT, new Color(0x00,0x5A,0x40));
                editBtn.setFont(DS.font(Font.BOLD, 10));
                editBtn.setForeground(DS.SUCCESS);
                editBtn.setMargin(new Insets(3, 6, 3, 6));

                deleteBtn = new StyledButton("Del", new Color(0x3A,0x10,0x18), DS.DANGER);
                deleteBtn.setFont(DS.font(Font.BOLD, 10));
                deleteBtn.setForeground(DS.DANGER);
                deleteBtn.setMargin(new Insets(3, 6, 3, 6));

                add(revealBtn); add(copyBtn); add(editBtn); add(deleteBtn);
            }
        }

        class ActionsRenderer implements TableCellRenderer {
            @Override public Component getTableCellRendererComponent(
                    JTable t, Object v, boolean sel, boolean foc, int r, int c) {
                ActionsPanel p = new ActionsPanel(revealedRows.contains(r));
                p.setBackground(sel ? new Color(0x00,0x4D,0x6E) : (r%2==0 ? DS.BG_CARD : DS.BG_ROW_ALT));
                p.setOpaque(true);
                return p;
            }
        }

        class ActionsEditor extends AbstractCellEditor implements TableCellEditor {
            private ActionsPanel panel;
            @Override public Component getTableCellEditorComponent(
                    JTable t, Object v, boolean sel, int r, int c) {
                panel = new ActionsPanel(revealedRows.contains(r));
                panel.setBackground(new Color(0x00,0x4D,0x6E));
                panel.setOpaque(true);

                panel.revealBtn.addActionListener(ae -> {
                    if (revealedRows.contains(r)) revealedRows.remove(r);
                    else revealedRows.add(r);
                    fireEditingStopped(); t.repaint();
                });

                panel.copyBtn.addActionListener(ae -> {
                    fireEditingStopped();
                    if (r >= displayList.size()) return;
                    String pwd = displayList.get(r).password;
                    java.awt.datatransfer.StringSelection clipContent =
                        new java.awt.datatransfer.StringSelection(pwd);
                    java.awt.Toolkit.getDefaultToolkit()
                        .getSystemClipboard().setContents(clipContent, clipContent);
                    panel.copyBtn.setText("Copied!");
                    panel.copyBtn.setForeground(DS.SUCCESS);
                    javax.swing.Timer timer = new javax.swing.Timer(1500, te -> {
                        panel.copyBtn.setText("Copy");
                        panel.copyBtn.setForeground(DS.ACCENT);
                    });
                    timer.setRepeats(false);
                    timer.start();

                    javax.swing.Timer clearTimer = new javax.swing.Timer(20_000, te -> {
                        try {
                            java.awt.datatransfer.Clipboard cb =
                                java.awt.Toolkit.getDefaultToolkit().getSystemClipboard();
                            String current = (String) cb.getData(java.awt.datatransfer.DataFlavor.stringFlavor);
                            if (pwd.equals(current)) {
                                cb.setContents(new java.awt.datatransfer.StringSelection(""), null);
                            }
                        } catch (Exception ignored) {}
                    });
                    clearTimer.setRepeats(false);
                    clearTimer.start();
                });

                panel.editBtn.addActionListener(ae -> {
                    fireEditingStopped();
                    if (r < displayList.size()) {
                        new EditCredentialFrame(displayList.get(r), service, DashboardFrame.this);
                    }
                });

                panel.deleteBtn.addActionListener(ae -> {
                    fireEditingStopped();
                    if (r >= displayList.size()) return;
                    int ok = JOptionPane.showConfirmDialog(DashboardFrame.this,
                        "Delete \"" + displayList.get(r).website + "\"?",
                        "Confirm Delete", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
                    if (ok == JOptionPane.YES_OPTION) {
                        service.delete(displayList.get(r).id);
                        loadData();
                    }
                });

                return panel;
            }
            @Override public Object getCellEditorValue() { return "ACTIONS"; }
        }

        table.getColumnModel().getColumn(CredentialTableModel.COL_ACTIONS).setCellRenderer(new ActionsRenderer());
        table.getColumnModel().getColumn(CredentialTableModel.COL_ACTIONS).setCellEditor(new ActionsEditor());

        JScrollPane scroll = new JScrollPane(table);
        scroll.setBorder(BorderFactory.createLineBorder(DS.BORDER, 1));
        scroll.setBackground(DS.BG_CARD);
        scroll.getViewport().setBackground(DS.BG_CARD);
        page.add(scroll, BorderLayout.CENTER);

        JPanel actionBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        actionBar.setOpaque(false);
        actionBar.setBorder(BorderFactory.createEmptyBorder(10, 0, 0, 0));

        StyledButton refreshBtn = new StyledButton("Refresh", DS.BG_INPUT, new Color(0x22,0x30,0x42));
        refreshBtn.setForeground(DS.TEXT_SEC);

        actionBar.add(refreshBtn);
        page.add(actionBar, BorderLayout.SOUTH);

        searchField.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
            public void insertUpdate(javax.swing.event.DocumentEvent e)  { filterTable(searchField.getText()); }
            public void removeUpdate(javax.swing.event.DocumentEvent e)  { filterTable(searchField.getText()); }
            public void changedUpdate(javax.swing.event.DocumentEvent e) { filterTable(searchField.getText()); }
        });
        clearBtn.addActionListener(e -> { searchField.setText(""); searchField.requestFocus(); });

        addBtn.addActionListener(e -> new AddCredentialFrame(userId, this));
        refreshBtn.addActionListener(e -> { loadData(); searchField.setText(""); });

        return page;
    }

    private void filterTable(String query) {
        revealedRows.clear();
        tableModel.setRowCount(0);
        displayList.clear();
        String q = query.trim().toLowerCase();
        for (Credential c : allCredentials) {
            if (q.isEmpty()
                    || c.website.toLowerCase().contains(q)
                    || c.username.toLowerCase().contains(q)) {
                displayList.add(c);
                tableModel.addCredential(c);
            }
        }
        updateCountLabel();
    }

    private void updateCountLabel() {
        if (countLbl == null) return;
        int total   = allCredentials.size();
        int showing = displayList.size();
        if (showing == total)
            countLbl.setText(total + (total == 1 ? " entry" : " entries"));
        else
            countLbl.setText("Showing " + showing + " of " + total);
    }

    private JPanel buildSettingsPage() {
        JPanel page = new JPanel(new BorderLayout());
        page.setOpaque(false);
        page.setBorder(BorderFactory.createEmptyBorder(28, 28, 28, 28));

        JLabel pageTitle = new JLabel("Settings");
        pageTitle.setFont(DS.font(Font.BOLD, 22)); pageTitle.setForeground(DS.TEXT_PRI);
        pageTitle.setBorder(BorderFactory.createEmptyBorder(0, 0, 20, 0));
        page.add(pageTitle, BorderLayout.NORTH);

        CardPanel card = new CardPanel(12, DS.BG_CARD, true);
        card.setLayout(new GridBagLayout());
        card.setBorder(BorderFactory.createEmptyBorder(24, 24, 24, 24));

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.insets = new Insets(5, 0, 5, 0);
        gbc.weightx = 1.0; gbc.gridx = 0; gbc.gridy = 0;

        JLabel sectionHdr = new JLabel("Change Master Password");
        sectionHdr.setFont(DS.font(Font.BOLD, 15)); sectionHdr.setForeground(DS.TEXT_PRI);

        JLabel sectionSub = new JLabel("You will remain signed in after the change.");
        sectionSub.setFont(DS.font(Font.PLAIN, 12)); sectionSub.setForeground(DS.TEXT_SEC);

        StyledPassField curPassField  = new StyledPassField(22);
        StyledPassField newPassField  = new StyledPassField(22);
        StyledPassField confPassField = new StyledPassField(22);

        JLabel statusLbl = new JLabel(" ");
        statusLbl.setFont(DS.font(Font.PLAIN, 12)); statusLbl.setForeground(DS.TEXT_SEC);

        StyledButton saveBtn = new StyledButton("Update Password", DS.ACCENT_DIM, DS.ACCENT);

        card.add(sectionHdr,  gbc); gbc.gridy++;
        card.add(sectionSub,  gbc); gbc.gridy++;
        card.add(Box.createVerticalStrut(14), gbc); gbc.gridy++;
        card.add(new FieldLabel("CURRENT PASSWORD"), gbc); gbc.gridy++;
        card.add(curPassField,  gbc); gbc.gridy++;
        card.add(Box.createVerticalStrut(6), gbc); gbc.gridy++;
        card.add(new FieldLabel("NEW PASSWORD"), gbc); gbc.gridy++;
        card.add(newPassField,  gbc); gbc.gridy++;
        card.add(Box.createVerticalStrut(6), gbc); gbc.gridy++;
        card.add(new FieldLabel("CONFIRM NEW PASSWORD"), gbc); gbc.gridy++;
        card.add(confPassField, gbc); gbc.gridy++;
        card.add(Box.createVerticalStrut(6), gbc); gbc.gridy++;
        card.add(statusLbl, gbc); gbc.gridy++;
        card.add(Box.createVerticalStrut(6), gbc); gbc.gridy++;
        card.add(saveBtn, gbc);

        AuthService auth = new AuthService();

        saveBtn.addActionListener(e -> {
            String cur  = new String(curPassField.getPassword());
            String nw   = new String(newPassField.getPassword());
            String conf = new String(confPassField.getPassword());

            if (cur.isBlank() || nw.isBlank() || conf.isBlank()) {
                statusLbl.setForeground(DS.DANGER);
                statusLbl.setText("All fields are required."); return;
            }
            if (!nw.equals(conf)) {
                statusLbl.setForeground(DS.DANGER);
                statusLbl.setText("New passwords do not match."); return;
            }
            if (nw.length() < 6) {
                statusLbl.setForeground(DS.DANGER);
                statusLbl.setText("Password must be at least 6 characters."); return;
            }
            if (auth.changePassword(userId, cur, nw)) {
                boolean reencrypted = service.reencryptAll(userId, cur.toCharArray(), nw.toCharArray());
                if (reencrypted) {
                    session.setMasterPassword(nw.toCharArray());
                    loadData();
                    statusLbl.setForeground(DS.SUCCESS);
                    statusLbl.setText("Password updated — all entries re-encrypted.");
                } else {
                    statusLbl.setForeground(DS.WARNING);
                    statusLbl.setText("Login password changed, but re-encryption failed. Contact support.");
                }
                curPassField.setText(""); newPassField.setText(""); confPassField.setText("");
            } else {
                statusLbl.setForeground(DS.DANGER);
                statusLbl.setText("Current password is incorrect.");
            }
        });

        JPanel wrapper = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        wrapper.setOpaque(false);
        card.setPreferredSize(new Dimension(420, card.getPreferredSize().height + 20));
        wrapper.add(card);
        page.add(wrapper, BorderLayout.CENTER);

        return page;
    }

    void loadData() {
        tableModel.setRowCount(0);
        displayList.clear();
        allCredentials.clear();
        revealedRows.clear();
        service.loadFromDB(userId, session.getMasterPassword());
        allCredentials.addAll(service.list);
        for (Credential c : allCredentials) {
            displayList.add(c);
            tableModel.addCredential(c);
        }
        updateCountLabel();
    }
}

class AddCredentialFrame extends JDialog {
    AddCredentialFrame(int userId, DashboardFrame parent) {
        super(parent, "Add New Password", true);
        setDefaultCloseOperation(DISPOSE_ON_CLOSE);

        JPanel root = new JPanel(new BorderLayout()) {
            @Override protected void paintComponent(Graphics g) {
                g.setColor(DS.BG_DEEP); g.fillRect(0, 0, getWidth(), getHeight());
            }
        };
        root.setBorder(BorderFactory.createEmptyBorder(28, 28, 28, 28));
        setContentPane(root);

        JLabel title = new JLabel("New Credential");
        title.setFont(DS.font(Font.BOLD, 20)); title.setForeground(DS.TEXT_PRI);
        title.setBorder(BorderFactory.createEmptyBorder(0, 0, 18, 0));
        root.add(title, BorderLayout.NORTH);

        CardPanel form = new CardPanel(12, DS.BG_CARD, true);
        form.setLayout(new GridBagLayout());
        form.setBorder(BorderFactory.createEmptyBorder(22, 22, 22, 22));

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.insets = new Insets(4, 0, 4, 0);
        gbc.weightx = 1.0; gbc.gridx = 0; gbc.gridy = 0;

        StyledField websiteField  = new StyledField(22);
        StyledField userField     = new StyledField(22);
        StyledPassField passField = new StyledPassField(22);

        JPanel passRow = new JPanel(new BorderLayout(6, 0));
        passRow.setOpaque(false);
        StyledButton genBtn = new StyledButton("Generate", DS.BG_INPUT, new Color(0x22,0x30,0x42));
        genBtn.setForeground(DS.TEXT_SEC);
        genBtn.setFont(DS.font(Font.BOLD, 11));
        genBtn.setMargin(new Insets(6, 10, 6, 10));
        passRow.add(passField, BorderLayout.CENTER);
        passRow.add(genBtn, BorderLayout.EAST);

        JLabel strengthLbl = new JLabel(" ");
        strengthLbl.setFont(DS.font(Font.PLAIN, 11));
        strengthLbl.setForeground(DS.TEXT_SEC);

        form.add(new FieldLabel("WEBSITE / APP"), gbc); gbc.gridy++;
        form.add(websiteField, gbc); gbc.gridy++;
        form.add(Box.createVerticalStrut(8), gbc); gbc.gridy++;
        form.add(new FieldLabel("USERNAME / EMAIL"), gbc); gbc.gridy++;
        form.add(userField, gbc); gbc.gridy++;
        form.add(Box.createVerticalStrut(8), gbc); gbc.gridy++;
        form.add(new FieldLabel("PASSWORD"), gbc); gbc.gridy++;
        form.add(passRow, gbc); gbc.gridy++;
        form.add(Box.createVerticalStrut(4), gbc); gbc.gridy++;
        form.add(strengthLbl, gbc);
        root.add(form, BorderLayout.CENTER);

        javax.swing.event.DocumentListener strengthListener = new javax.swing.event.DocumentListener() {
            void update() {
                int score = PasswordGenerator.score(new String(passField.getPassword()));
                strengthLbl.setText(new String(passField.getPassword()).isEmpty() ? " "
                    : "Strength: " + PasswordGenerator.label(score));
                strengthLbl.setForeground(PasswordGenerator.color(score));
            }
            public void insertUpdate(javax.swing.event.DocumentEvent e)  { update(); }
            public void removeUpdate(javax.swing.event.DocumentEvent e)  { update(); }
            public void changedUpdate(javax.swing.event.DocumentEvent e) { update(); }
        };
        passField.getDocument().addDocumentListener(strengthListener);
        genBtn.addActionListener(e -> {
            String generated = PasswordGenerator.generate(16);
            passField.setText(generated);
            passField.setEchoChar((char) 0);
        });

        JPanel btnRow = new JPanel(new GridLayout(1, 2, 12, 0));
        btnRow.setOpaque(false);
        btnRow.setBorder(BorderFactory.createEmptyBorder(18, 0, 0, 0));

        StyledButton cancelBtn = new StyledButton("Cancel", DS.BG_INPUT, new Color(0x22,0x30,0x42));
        cancelBtn.setForeground(DS.TEXT_SEC);
        StyledButton saveBtn = new StyledButton("Save Password", DS.ACCENT_DIM, DS.ACCENT);

        btnRow.add(cancelBtn); btnRow.add(saveBtn);
        root.add(btnRow, BorderLayout.SOUTH);

        CredentialService service = new CredentialService();

        saveBtn.addActionListener(e -> {
            String w = websiteField.getText().trim();
            String u = userField.getText().trim();
            String p = new String(passField.getPassword());
            if (w.isEmpty() || u.isEmpty() || p.isEmpty()) {
                JOptionPane.showMessageDialog(this,
                    "All fields are required.", "Validation", JOptionPane.WARNING_MESSAGE);
                return;
            }
            service.add(userId, w, u, p, parent.getSession().getMasterPassword());
            try { Thread.sleep(200); } catch (Exception ignored) {}
            parent.loadData();
            dispose();
        });
        cancelBtn.addActionListener(e -> dispose());

        pack();
        setMinimumSize(new Dimension(390, getHeight()));
        setLocationRelativeTo(parent);
        setVisible(true);
    }
}

class EditCredentialFrame extends JDialog {
    EditCredentialFrame(Credential cred, CredentialService service, DashboardFrame parent) {
        super(parent, "Edit Credential", true);
        setDefaultCloseOperation(DISPOSE_ON_CLOSE);

        JPanel root = new JPanel(new BorderLayout()) {
            @Override protected void paintComponent(Graphics g) {
                g.setColor(DS.BG_DEEP); g.fillRect(0, 0, getWidth(), getHeight());
            }
        };
        root.setBorder(BorderFactory.createEmptyBorder(28, 28, 28, 28));
        setContentPane(root);

        JLabel title = new JLabel("Edit Credential");
        title.setFont(DS.font(Font.BOLD, 20)); title.setForeground(DS.TEXT_PRI);
        title.setBorder(BorderFactory.createEmptyBorder(0, 0, 18, 0));
        root.add(title, BorderLayout.NORTH);

        CardPanel form = new CardPanel(12, DS.BG_CARD, true);
        form.setLayout(new GridBagLayout());
        form.setBorder(BorderFactory.createEmptyBorder(22, 22, 22, 22));

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.insets = new Insets(4, 0, 4, 0);
        gbc.weightx = 1.0; gbc.gridx = 0; gbc.gridy = 0;

        StyledField websiteField  = new StyledField(22);
        StyledField userField     = new StyledField(22);
        StyledPassField passField = new StyledPassField(22);

        websiteField.setText(cred.website);
        userField.setText(cred.username);
        passField.setText(cred.password);

        JCheckBox showPass = new JCheckBox("Show password");
        showPass.setOpaque(false);
        showPass.setForeground(DS.TEXT_SEC);
        showPass.setFont(DS.font(Font.PLAIN, 12));
        showPass.addActionListener(e ->
            passField.setEchoChar(showPass.isSelected() ? (char)0 : '\u2022'));

        JPanel passRow = new JPanel(new BorderLayout(6, 0));
        passRow.setOpaque(false);
        StyledButton genBtn = new StyledButton("Generate", DS.BG_INPUT, new Color(0x22,0x30,0x42));
        genBtn.setForeground(DS.TEXT_SEC);
        genBtn.setFont(DS.font(Font.BOLD, 11));
        genBtn.setMargin(new Insets(6, 10, 6, 10));
        passRow.add(passField, BorderLayout.CENTER);
        passRow.add(genBtn, BorderLayout.EAST);

        JLabel strengthLbl = new JLabel(" ");
        strengthLbl.setFont(DS.font(Font.PLAIN, 11));
        strengthLbl.setForeground(DS.TEXT_SEC);

        javax.swing.event.DocumentListener strengthListener = new javax.swing.event.DocumentListener() {
            void update() {
                int score = PasswordGenerator.score(new String(passField.getPassword()));
                strengthLbl.setText(new String(passField.getPassword()).isEmpty() ? " "
                    : "Strength: " + PasswordGenerator.label(score));
                strengthLbl.setForeground(PasswordGenerator.color(score));
            }
            public void insertUpdate(javax.swing.event.DocumentEvent e)  { update(); }
            public void removeUpdate(javax.swing.event.DocumentEvent e)  { update(); }
            public void changedUpdate(javax.swing.event.DocumentEvent e) { update(); }
        };
        passField.getDocument().addDocumentListener(strengthListener);
        strengthListener.insertUpdate(null);
        genBtn.addActionListener(e -> {
            passField.setText(PasswordGenerator.generate(16));
            showPass.setSelected(true);
            passField.setEchoChar((char) 0);
        });

        form.add(new FieldLabel("WEBSITE / APP"), gbc); gbc.gridy++;
        form.add(websiteField, gbc); gbc.gridy++;
        form.add(Box.createVerticalStrut(8), gbc); gbc.gridy++;
        form.add(new FieldLabel("USERNAME / EMAIL"), gbc); gbc.gridy++;
        form.add(userField, gbc); gbc.gridy++;
        form.add(Box.createVerticalStrut(8), gbc); gbc.gridy++;
        form.add(new FieldLabel("PASSWORD"), gbc); gbc.gridy++;
        form.add(passRow, gbc); gbc.gridy++;
        form.add(Box.createVerticalStrut(4), gbc); gbc.gridy++;
        form.add(strengthLbl, gbc); gbc.gridy++;
        form.add(showPass, gbc);
        root.add(form, BorderLayout.CENTER);

        JPanel btnRow = new JPanel(new GridLayout(1, 2, 12, 0));
        btnRow.setOpaque(false);
        btnRow.setBorder(BorderFactory.createEmptyBorder(18, 0, 0, 0));

        StyledButton cancelBtn = new StyledButton("Cancel", DS.BG_INPUT, new Color(0x22,0x30,0x42));
        cancelBtn.setForeground(DS.TEXT_SEC);
        StyledButton saveBtn = new StyledButton("Save Changes", DS.ACCENT_DIM, DS.ACCENT);

        btnRow.add(cancelBtn); btnRow.add(saveBtn);
        root.add(btnRow, BorderLayout.SOUTH);

        saveBtn.addActionListener(e -> {
            String w = websiteField.getText().trim();
            String u = userField.getText().trim();
            String p = new String(passField.getPassword());
            if (w.isEmpty() || u.isEmpty() || p.isEmpty()) {
                JOptionPane.showMessageDialog(this,
                    "All fields are required.", "Validation", JOptionPane.WARNING_MESSAGE);
                return;
            }
            if (service.update(cred.id, w, u, p, parent.getSession().getMasterPassword())) {
                parent.loadData();
                dispose();
            } else {
                JOptionPane.showMessageDialog(this,
                    "Failed to update. Please try again.", "Error", JOptionPane.ERROR_MESSAGE);
            }
        });
        cancelBtn.addActionListener(e -> dispose());

        pack();
        setMinimumSize(new Dimension(390, getHeight()));
        setLocationRelativeTo(parent);
        setVisible(true);
    }
}

public class Main {
    public static void main(String[] args) {
        try { UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName()); }
        catch (Exception ignored) {}

        UIManager.put("OptionPane.background",        DS.BG_CARD);
        UIManager.put("Panel.background",             DS.BG_CARD);
        UIManager.put("OptionPane.messageForeground", DS.TEXT_PRI);
        UIManager.put("Button.background",            DS.BG_INPUT);
        UIManager.put("Button.foreground",            DS.TEXT_PRI);

        try {
            DBConnection.initSchema();
            System.out.println("Database schema ready.");
        } catch (Exception e) {
            e.printStackTrace();
            JOptionPane.showMessageDialog(null,
                "Database connection failed.\nCheck your MySQL server and credentials.",
                "Connection Error", JOptionPane.ERROR_MESSAGE);
            return;
        }

        SwingUtilities.invokeLater(LoginFrame::new);
    }
}

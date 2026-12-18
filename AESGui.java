import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.border.TitledBorder;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.util.Arrays;

/**
 * Swing graphical interface for AES encryption and decryption.
 *
 * Flow:
 *  1. Choose key type (raw hex key or passphrase) and enter / generate a key.
 *  2. Type a plaintext message and click "Encrypt" -> Base64 ciphertext appears.
 *  3. Click "Decrypt" -> the ciphertext is decrypted and the original message is shown.
 *
 * Run:  javac *.java  &&  java AESGui
 */
public class AESGui extends JFrame {

    private static final String MODE_HEX = "Raw AES key (hex)";
    private static final String MODE_PASS = "Passphrase (PBKDF2 -> 256-bit key)";

    private final JComboBox<String> keyMode = new JComboBox<>(new String[]{MODE_HEX, MODE_PASS});
    private final JPasswordField keyField = new JPasswordField(40);
    private final JCheckBox showKey = new JCheckBox("Show");
    private final JComboBox<Integer> keySize = new JComboBox<>(new Integer[]{128, 192, 256});
    private final JButton generateBtn = new JButton("Generate random key");

    private final JTextArea plaintextArea = new JTextArea(5, 50);
    private final JTextArea ciphertextArea = new JTextArea(5, 50);
    private final JTextArea decryptedArea = new JTextArea(5, 50);
    private final JLabel status = new JLabel(" ");

    public AESGui() {
        super("AES Encryption / Decryption (AES-GCM)");
        setDefaultCloseOperation(EXIT_ON_CLOSE);

        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBorder(new EmptyBorder(12, 12, 12, 12));
        root.add(buildKeyPanel(), BorderLayout.NORTH);
        root.add(buildTextPanel(), BorderLayout.CENTER);
        root.add(buildStatusBar(), BorderLayout.SOUTH);
        setContentPane(root);

        wireEvents();
        pack();
        setMinimumSize(getSize());
        setLocationRelativeTo(null);
    }

    // ------------------------------------------------------------------ layout

    private JPanel buildKeyPanel() {
        JPanel p = new JPanel(new GridBagLayout());
        p.setBorder(new TitledBorder("1. Secret key (minimum 128 bits, never hard-coded)"));
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(4, 4, 4, 4);
        c.anchor = GridBagConstraints.WEST;

        c.gridx = 0; c.gridy = 0; p.add(new JLabel("Key type:"), c);
        c.gridx = 1; c.gridwidth = 3; p.add(keyMode, c);

        c.gridwidth = 1;
        c.gridx = 0; c.gridy = 1; p.add(new JLabel("Key:"), c);
        c.gridx = 1; c.fill = GridBagConstraints.HORIZONTAL; c.weightx = 1; p.add(keyField, c);
        c.gridx = 2; c.fill = GridBagConstraints.NONE; c.weightx = 0; p.add(showKey, c);

        JPanel gen = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        gen.add(new JLabel("Size (bits):"));
        gen.add(keySize);
        gen.add(generateBtn);
        c.gridx = 1; c.gridy = 2; c.gridwidth = 3; p.add(gen, c);

        keySize.setSelectedItem(256);
        keyField.setToolTipText("Hex key: 32, 48 or 64 hex characters (128/192/256 bits)");
        return p;
    }

    private JPanel buildTextPanel() {
        JPanel p = new JPanel(new GridLayout(3, 1, 8, 8));

        JButton encryptBtn = new JButton("Encrypt  ↓");
        JButton decryptBtn = new JButton("Decrypt  ↓");
        JButton copyBtn = new JButton("Copy");
        JButton clearBtn = new JButton("Clear all");

        encryptBtn.addActionListener(e -> onEncrypt());
        decryptBtn.addActionListener(e -> onDecrypt());
        copyBtn.addActionListener(e -> {
            Toolkit.getDefaultToolkit().getSystemClipboard()
                    .setContents(new StringSelection(ciphertextArea.getText()), null);
            setStatus("Ciphertext copied to clipboard.", false);
        });
        clearBtn.addActionListener(e -> {
            plaintextArea.setText("");
            ciphertextArea.setText("");
            decryptedArea.setText("");
            setStatus(" ", false);
        });

        p.add(section("2. Plaintext message", plaintextArea, encryptBtn, clearBtn));
        p.add(section("3. Ciphertext (Base64) - you can also paste ciphertext here", ciphertextArea, decryptBtn, copyBtn));
        decryptedArea.setEditable(false);
        p.add(section("4. Decrypted message", decryptedArea));
        return p;
    }

    private JPanel section(String title, JTextArea area, JButton... buttons) {
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        JPanel p = new JPanel(new BorderLayout(4, 4));
        p.setBorder(new TitledBorder(title));
        p.add(new JScrollPane(area), BorderLayout.CENTER);
        if (buttons.length > 0) {
            JPanel b = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
            for (JButton btn : buttons) b.add(btn);
            p.add(b, BorderLayout.SOUTH);
        }
        return p;
    }

    private JPanel buildStatusBar() {
        JPanel p = new JPanel(new BorderLayout());
        p.add(status, BorderLayout.CENTER);
        return p;
    }

    // ------------------------------------------------------------------ events

    private void wireEvents() {
        char echo = keyField.getEchoChar();
        showKey.addActionListener(e -> keyField.setEchoChar(showKey.isSelected() ? (char) 0 : echo));

        keyMode.addActionListener(e -> {
            boolean hex = MODE_HEX.equals(keyMode.getSelectedItem());
            keySize.setEnabled(hex);
            generateBtn.setEnabled(hex);
            keyField.setText("");
            keyField.setToolTipText(hex
                    ? "Hex key: 32, 48 or 64 hex characters (128/192/256 bits)"
                    : "Passphrase: at least 8 characters");
        });

        generateBtn.addActionListener(e -> {
            try {
                int bits = (Integer) keySize.getSelectedItem();
                keyField.setText(AESCipher.generateKeyHex(bits));
                showKey.setSelected(true);
                keyField.setEchoChar((char) 0);
                setStatus("Generated a random " + bits + "-bit key. Save it: you need the same key to decrypt.", false);
            } catch (Exception ex) {
                setStatus("Key generation failed: " + ex.getMessage(), true);
            }
        });
    }

    private boolean passphraseMode() {
        return MODE_PASS.equals(keyMode.getSelectedItem());
    }

    private void onEncrypt() {
        String plaintext = plaintextArea.getText();
        if (plaintext.isEmpty()) { setStatus("Enter a plaintext message first.", true); return; }
        char[] keyChars = keyField.getPassword();
        if (keyChars.length == 0) { setStatus("Enter or generate a key first.", true); return; }
        try {
            String ct = passphraseMode()
                    ? AESCipher.encryptWithPassphrase(plaintext, keyChars)
                    : AESCipher.encrypt(plaintext, AESCipher.keyFromHex(new String(keyChars)));
            ciphertextArea.setText(ct);
            decryptedArea.setText("");
            setStatus("Encrypted successfully with AES-GCM.", false);
        } catch (IllegalArgumentException ex) {
            setStatus(ex.getMessage(), true);
        } catch (Exception ex) {
            setStatus("Encryption failed: " + ex.getMessage(), true);
        } finally {
            Arrays.fill(keyChars, '\0');   // wipe key copy from memory
        }
    }

    private void onDecrypt() {
        String ct = ciphertextArea.getText().trim();
        if (ct.isEmpty()) { setStatus("There is no ciphertext to decrypt.", true); return; }
        char[] keyChars = keyField.getPassword();
        if (keyChars.length == 0) { setStatus("Enter the key used for encryption.", true); return; }
        try {
            String pt;
            if (passphraseMode()) {
                pt = AESCipher.decryptWithPassphrase(ct, keyChars);
            } else {
                SecretKey key = AESCipher.keyFromHex(new String(keyChars));
                pt = AESCipher.decrypt(ct, key);
            }
            decryptedArea.setText(pt);
            setStatus("Decrypted successfully - original message restored.", false);
        } catch (AEADBadTagException ex) {
            decryptedArea.setText("");
            setStatus("Decryption failed: wrong key, or the ciphertext was modified.", true);
        } catch (IllegalArgumentException ex) {
            setStatus(ex.getMessage(), true);
        } catch (Exception ex) {
            setStatus("Decryption failed: " + ex.getMessage(), true);
        } finally {
            Arrays.fill(keyChars, '\0');
        }
    }

    private void setStatus(String msg, boolean error) {
        status.setText(msg);
        status.setForeground(error ? new Color(180, 0, 0) : new Color(0, 110, 0));
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            try { UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName()); } catch (Exception ignored) { }
            new AESGui().setVisible(true);
        });
    }
}

package al.gjyshja.meson;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Lessons downloaded after the app was installed. Files are kept under their SHA-256, so a
 * half-finished download is simply continued next time. A new version is used only when every one
 * of its files has arrived intact and its lessons make sense; until then nothing changes.
 */
final class Store {
    interface Connector {
        HttpURLConnection open(URL url) throws IOException;
    }

    private final File folder, current;
    private final Manifest bundled;
    private final Map<String, String> bundledNames = new HashMap<String, String>();   // by hash

    Store(File folder, Manifest bundled) {
        this.folder = folder;
        this.bundled = bundled;
        current = new File(folder, "manifest.txt");
        for (Map.Entry<String, Manifest.Entry> e : bundled.files.entrySet()) {
            bundledNames.put(e.getValue().hash, e.getKey());
        }
    }

    /** The newest complete lessons on this phone. */
    Manifest active() {
        try {
            FileInputStream in = new FileInputStream(current);
            try {
                Manifest m = Manifest.readIfNewer(in, bundled.version);
                if (m != null && missing(m) == null) return m;
            } finally {
                in.close();
            }
        } catch (IOException e) {
            // Nothing downloaded yet, or it is damaged: the lessons in the app always work.
        }
        return bundled;
    }

    /** The downloaded file, or null when the app itself already contains it. */
    File file(Manifest.Entry entry) {
        return bundledNames.containsKey(entry.hash) ? null : new File(folder, entry.hash);
    }

    /** Where the app contains a file, which may have had another name when the app was built. */
    String bundledName(Manifest.Entry entry) {
        return bundledNames.get(entry.hash);
    }

    private Manifest.Entry missing(Manifest m) {
        for (Manifest.Entry e : m.files.values()) {
            File f = file(e);
            if (f != null && f.length() != e.size) return e;
        }
        return null;
    }

    /** Fetches newer lessons. Returns true when there are some, ready to use. */
    boolean update(String base, Connector net) throws IOException {
        InputStream list = get(net, base + "manifest.txt");
        byte[] raw;
        Manifest fresh;
        try {
            KeepCopy copy = new KeepCopy(list);
            fresh = Manifest.readIfNewer(copy, active().version);
            if (fresh == null) return false;
            raw = copy.seen.toByteArray();
        } finally {
            list.close();
        }
        if (!folder.isDirectory() && !folder.mkdirs()) throw new IOException("no folder");

        // Check the lessons first: if they are broken there is no point fetching the rest.
        Manifest.Entry lessons = fresh.files.get("lessons.txt");
        File lessonsFile = file(lessons);
        if (lessonsFile != null) {
            download(net, base + "lessons.txt", lessons, lessonsFile);
            FileInputStream in = new FileInputStream(lessonsFile);
            try {
                Lessons.check(Lessons.read(new InputStreamReader(in, "UTF-8")), fresh.files.keySet());
            } finally {
                in.close();
            }
        }
        for (Map.Entry<String, Manifest.Entry> e : fresh.files.entrySet()) {
            File target = file(e.getValue());
            if (target != null) download(net, base + e.getKey(), e.getValue(), target);
        }
        write(new ByteArrayInputStream(raw), current, Integer.MAX_VALUE, null);
        return true;
    }

    /** Removes files no longer used. Only safe before any lesson is on screen. */
    void tidy(Manifest inUse) {
        File[] all = folder.listFiles();
        if (all == null || inUse == bundled) return;   // keep a half-finished first download
        Set<String> keep = new HashSet<String>();
        keep.add(current.getName());
        for (Manifest.Entry e : inUse.files.values()) keep.add(e.hash);
        for (File f : all) if (!keep.contains(f.getName())) f.delete();
    }

    private void download(Connector net, String url, Manifest.Entry entry, File target)
            throws IOException {
        if (target.length() == entry.size) return;
        InputStream in = get(net, url);
        try {
            write(in, target, entry.size, entry.hash);
        } finally {
            in.close();
        }
    }

    private static InputStream get(Connector net, String url) throws IOException {
        HttpURLConnection c = net.open(new URL(url));
        c.setConnectTimeout(15000);
        c.setReadTimeout(20000);
        c.setUseCaches(false);
        if (c.getResponseCode() != 200) {
            c.disconnect();
            throw new IOException(c.getResponseCode() + " for " + url);
        }
        return c.getInputStream();
    }

    /** Writes beside the target and renames, so a file is either whole or not there. */
    private static void write(InputStream in, File target, int maxSize, String hash)
            throws IOException {
        File part = new File(target.getPath() + ".part");
        MessageDigest sha;
        try {
            sha = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("no SHA-256");
        }
        FileOutputStream out = new FileOutputStream(part);
        try {
            byte[] buffer = new byte[8192];
            long total = 0;
            for (int n; (n = in.read(buffer)) > 0; ) {
                total += n;
                if (total > maxSize) throw new IOException("too long: " + target.getName());
                sha.update(buffer, 0, n);
                out.write(buffer, 0, n);
            }
            out.getFD().sync();
        } finally {
            out.close();
        }
        if (hash != null && !hash.equals(hex(sha.digest()))) {
            part.delete();
            throw new IOException("damaged: " + target.getName());
        }
        if (!part.renameTo(target)) throw new IOException("cannot save " + target.getName());
    }

    private static String hex(byte[] bytes) {
        StringBuilder s = new StringBuilder();
        for (byte b : bytes) s.append(Character.forDigit((b >> 4) & 15, 16)).append(Character.forDigit(b & 15, 16));
        return s.toString();
    }

    /** Remembers what was read, and gives up on an endless answer. */
    private static final class KeepCopy extends InputStream {
        final ByteArrayOutputStream seen = new ByteArrayOutputStream();
        private final InputStream in;

        KeepCopy(InputStream in) {
            this.in = in;
        }

        @Override public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) < 0 ? -1 : one[0] & 255;
        }

        @Override public int read(byte[] b, int off, int len) throws IOException {
            int n = in.read(b, off, len);
            if (n > 0) seen.write(b, off, n);
            if (seen.size() > 4000000) throw new IOException("manifest too long");
            return n;
        }
    }
}

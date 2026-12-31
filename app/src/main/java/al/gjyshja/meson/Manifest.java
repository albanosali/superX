package al.gjyshja.meson;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The list of files in one version of the lessons. The first line is "gjmeson FORMAT VERSION",
 * every other line is "SHA256 SIZE NAME".
 */
final class Manifest {
    static final int FORMAT = 1;
    private static final int MAX_FILES = 20000, MAX_SIZE = 1000000;

    static final class Entry {
        final String hash;
        final int size;

        Entry(String hash, int size) {
            this.hash = hash;
            this.size = size;
        }
    }

    final int version;
    final Map<String, Entry> files = new LinkedHashMap<String, Entry>();

    private Manifest(int version) {
        this.version = version;
    }

    /** Reads a manifest, or returns null, after only the first line, if it is not newer. */
    static Manifest readIfNewer(InputStream source, int thanVersion) throws IOException {
        BufferedReader in = new BufferedReader(new InputStreamReader(source, "UTF-8"));
        String first = in.readLine();
        String[] head = first == null ? new String[0] : first.split(" ");
        try {
            if (head.length != 3 || !head[0].equals("gjmeson")) throw new IOException("not a manifest");
            // A newer format is meant for a newer app. Keep what we have.
            if (Integer.parseInt(head[1]) != FORMAT) return null;
            Manifest m = new Manifest(Integer.parseInt(head[2]));
            if (m.version <= thanVersion) return null;
            for (String line; (line = in.readLine()) != null; ) {
                String[] p = line.split(" ");
                if (p.length != 3 || !p[0].matches("[0-9a-f]{64}")
                        || !p[2].matches("(img/|audio/)?[a-z0-9_-]+\\.(png|mp3|txt)")) {
                    throw new IOException("bad line: " + line);
                }
                int size = Integer.parseInt(p[1]);
                if (size <= 0 || size > MAX_SIZE || m.files.size() >= MAX_FILES) {
                    throw new IOException("too large: " + line);
                }
                m.files.put(p[2], new Entry(p[0], size));
            }
            if (!m.files.containsKey("lessons.txt")) throw new IOException("no lessons");
            return m;
        } catch (NumberFormatException e) {
            throw new IOException("bad number in manifest");
        }
    }
}

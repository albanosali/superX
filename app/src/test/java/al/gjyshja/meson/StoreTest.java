package al.gjyshja.meson;

import static org.junit.Assert.*;

import java.io.*;
import java.net.*;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.*;
import org.junit.*;
import org.junit.rules.TemporaryFolder;

/** Serves lessons from a real web server and breaks them in the ways the internet can. */
public class StoreTest {
    @Rule public TemporaryFolder temp = new TemporaryFolder();
    private final Map<String, byte[]> site = Collections.synchronizedMap(new TreeMap<>());
    private final List<String> asked = Collections.synchronizedList(new ArrayList<>());
    private ServerSocket server;
    private String base;
    private File folder;
    private Store store;
    private Manifest bundled;

    private static final Store.Connector NET = url -> (HttpURLConnection) url.openConnection();

    @Before public void start() throws Exception {
        server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        Thread t = new Thread(this::serve);
        t.setDaemon(true);
        t.start();
        base = "http://127.0.0.1:" + server.getLocalPort() + "/";
        folder = new File(temp.getRoot(), "lessons");
        lessons("a", "b", "c");
        bundled = Manifest.readIfNewer(new ByteArrayInputStream(manifest(1, 5)), 0);
        store = new Store(folder, bundled);
    }

    private void serve() {
        while (true) {
            try (Socket c = server.accept()) {
                BufferedReader in = new BufferedReader(new InputStreamReader(c.getInputStream()));
                String name = in.readLine().split(" ")[1].substring(1);
                while (!in.readLine().isEmpty()) { }
                asked.add(name);
                byte[] data = site.get(name);
                OutputStream out = c.getOutputStream();
                out.write(((data == null ? "HTTP/1.0 404 No\r\n" : "HTTP/1.0 200 OK\r\nContent-Length: "
                        + data.length + "\r\n") + "\r\n").getBytes());
                if (data != null) out.write(data);
                out.flush();
            } catch (SocketException closed) {
                if (server.isClosed()) return;
            } catch (IOException ignored) { }
        }
    }

    @After public void stop() throws IOException { server.close(); }

    private void lessons(String... words) throws Exception {
        StringBuilder s = new StringBuilder("= t | p | Titull\n");
        site.put("img/p.png", "topic".getBytes());
        for (String w : words) {
            s.append(w + " | " + w + " | " + w + " | " + w + " | " + w + " | " + w + "\n");
            site.put("img/" + w + ".png", ("picture " + w).getBytes());
            for (String k : new String[]{"en_", "slow_", "sq_"})
                site.put("audio/" + k + w + ".mp3", (k + w).getBytes());
        }
        site.put("lessons.txt", s.toString().getBytes("UTF-8"));
    }

    private byte[] manifest(int format, int version) throws Exception {
        StringBuilder s = new StringBuilder("gjmeson " + format + " " + version + "\n");
        for (Map.Entry<String, byte[]> e : site.entrySet()) {
            if (e.getKey().equals("manifest.txt")) continue;
            byte[] h = MessageDigest.getInstance("SHA-256").digest(e.getValue());
            s.append(String.format("%064x", new java.math.BigInteger(1, h)))
                    .append(" " + e.getValue().length + " " + e.getKey() + "\n");
        }
        return s.toString().getBytes("UTF-8");
    }

    private void publish(int version) throws Exception { site.put("manifest.txt", manifest(1, version)); }

    private void assertRefused() {
        try {
            assertFalse(store.update(base, NET));
        } catch (IOException expected) { }
        assertSame(bundled, store.active());
    }

    @Test public void newWordArrivesAndOnlyNewFilesAreFetched() throws Exception {
        lessons("a", "b", "c", "d");
        publish(6);
        assertTrue(store.update(base, NET));
        assertEquals(6, store.active().version);
        assertEquals(new TreeSet<>(Arrays.asList("manifest.txt", "lessons.txt", "img/d.png",
                "audio/en_d.mp3", "audio/slow_d.mp3", "audio/sq_d.mp3")), new TreeSet<>(asked));
        File f = store.file(store.active().files.get("audio/en_d.mp3"));
        assertEquals("en_d", new String(Files.readAllBytes(f.toPath())));
        assertFalse(store.update(base, NET));
        // A restarted app still has them, without internet.
        assertEquals(6, new Store(folder, bundled).active().version);
    }

    @Test public void sameOrOlderVersionIsIgnored() throws Exception {
        lessons("a", "b", "c", "d");
        publish(5);
        assertRefused();
        publish(4);
        assertRefused();
        assertEquals(Arrays.asList("manifest.txt", "manifest.txt"), asked);
    }

    @Test public void offlineKeepsBundledLessons() throws Exception {
        server.close();
        assertRefused();
    }

    @Test public void interruptedDownloadContinuesNextTime() throws Exception {
        lessons("a", "b", "c", "d");
        publish(6);
        byte[] last = site.remove("img/d.png");
        assertRefused();
        store.tidy(store.active());
        site.put("img/d.png", last);
        asked.clear();
        assertTrue(store.update(base, NET));
        assertEquals(Arrays.asList("manifest.txt", "img/d.png"), asked);
    }

    @Test public void damagedFileIsRefused() throws Exception {
        lessons("a", "b", "c", "d");
        publish(6);
        site.put("audio/en_d.mp3", "EN_D".getBytes());
        assertRefused();
        site.put("audio/en_d.mp3", new byte[5000]);
        assertRefused();
    }

    @Test public void brokenLessonsAreRefused() throws Exception {
        lessons("a", "b");                                   // too few for the game
        publish(6);
        assertRefused();
        lessons("a", "b", "c", "d");
        site.remove("audio/slow_d.mp3");                      // a word without its recording
        publish(6);
        assertRefused();
        site.put("lessons.txt", "= t | p\n".getBytes());
        publish(6);
        assertRefused();
    }

    @Test public void strangeAnswersAreRefused() throws Exception {
        for (String s : new String[]{"", "<html>Log in to the Wi-Fi</html>", "gjmeson 1 x", "gjmeson 1 9\n",
                "gjmeson 1 9\n" + String.format("%064d", 0) + " 5 ../../evil.txt\n"}) {
            site.put("manifest.txt", s.getBytes());
            assertRefused();
        }
        lessons("a", "b", "c", "d");
        site.put("manifest.txt", manifest(2, 9));             // made for a future app
        assertRefused();
    }

    @Test public void newerAppReplacesOlderDownload() throws Exception {
        lessons("a", "b", "c", "d");
        publish(6);
        assertTrue(store.update(base, NET));
        Manifest newApp = Manifest.readIfNewer(new ByteArrayInputStream(manifest(1, 7)), 0);
        assertSame(newApp, new Store(folder, newApp).active());
    }

    @Test public void lostFileFallsBackThenRepairs() throws Exception {
        lessons("a", "b", "c", "d");
        publish(6);
        assertTrue(store.update(base, NET));
        assertTrue(store.file(store.active().files.get("img/d.png")).delete());
        assertSame(bundled, store.active());
        assertTrue(store.update(base, NET));
        assertEquals(6, store.active().version);
    }

    @Test public void tidyRemovesOnlyUnusedFiles() throws Exception {
        lessons("a", "b", "c", "d");
        publish(6);
        assertTrue(store.update(base, NET));
        lessons("a", "b", "c", "e");
        site.keySet().removeIf(k -> k.matches(".*[/_]d\\..*"));
        publish(7);
        assertTrue(store.update(base, NET));
        store.tidy(store.active());
        assertEquals(6, folder.list().length);                // manifest, lessons, 4 files for e
        assertEquals(7, store.active().version);
    }
}

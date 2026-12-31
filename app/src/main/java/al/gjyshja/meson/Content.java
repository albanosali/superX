package al.gjyshja.meson;

import android.content.Context;
import android.content.res.AssetFileDescriptor;
import android.media.MediaPlayer;
import android.os.Build;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.List;

import javax.net.ssl.HttpsURLConnection;

/** One version of the lessons: the words, and where each picture and recording is found. */
final class Content {
    final List<Lessons.Topic> topics;
    final int version;
    private final Context context;
    private final Store store;
    private final Manifest manifest;

    private Content(Context context, Store store, Manifest manifest) throws IOException {
        this.context = context;
        this.store = store;
        this.manifest = manifest;
        version = manifest.version;
        InputStreamReader in = new InputStreamReader(open("lessons.txt"), "UTF-8");
        try {
            topics = Lessons.read(in);
        } finally {
            in.close();
        }
        Lessons.check(topics, manifest.files.keySet());
    }

    static Content load(Context context, boolean starting) {
        try {
            Manifest bundled = bundled(context);
            Store store = store(context, bundled);
            Manifest newest = store.active();
            if (starting) store.tidy(newest);
            try {
                return new Content(context, store, newest);
            } catch (IOException damaged) {
                return new Content(context, store, bundled);
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);   // the app itself is broken
        }
    }

    /**
     * Looks for newer lessons on the internet. Slow: never call it from the screen's thread.
     * Fails when there is no internet or a download is unfinished; what is on the phone stays good.
     */
    static boolean update(Context context) throws IOException {
        try {
            return store(context, bundled(context)).update(BuildConfig.CONTENT_URL,
                    new Store.Connector() {
                        @Override public HttpURLConnection open(URL url) throws IOException {
                            HttpURLConnection c = (HttpURLConnection) url.openConnection();
                            if (Build.VERSION.SDK_INT < 21 && c instanceof HttpsURLConnection) {
                                ((HttpsURLConnection) c).setSSLSocketFactory(new Tls12());
                            }
                            return c;
                        }
                    });
        } catch (RuntimeException e) {
            // Some old phones report network trouble this way.
            throw new IOException(e.toString());
        }
    }

    private static Manifest bundled(Context context) throws IOException {
        InputStream in = context.getAssets().open("manifest.txt");
        try {
            return Manifest.readIfNewer(in, 0);
        } finally {
            in.close();
        }
    }

    private static Store store(Context context, Manifest bundled) {
        return new Store(new File(context.getFilesDir(), "lessons"), bundled);
    }

    private File downloaded(String name) {
        Manifest.Entry e = manifest.files.get(name);
        return e == null ? null : store.file(e);
    }

    private String asset(String name) throws IOException {
        Manifest.Entry wanted = manifest.files.get(name);
        return wanted == null ? name : store.bundledName(wanted);
    }

    InputStream open(String name) throws IOException {
        File f = downloaded(name);
        return f != null ? new FileInputStream(f) : context.getAssets().open(asset(name));
    }

    void play(String name, MediaPlayer player) throws IOException {
        File f = downloaded(name);
        if (f != null) {
            FileInputStream in = new FileInputStream(f);
            player.setDataSource(in.getFD());
            in.close();
        } else {
            AssetFileDescriptor a = context.getAssets().openFd(asset(name));
            player.setDataSource(a.getFileDescriptor(), a.getStartOffset(), a.getLength());
            a.close();
        }
    }
}

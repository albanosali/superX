package al.gjyshja.meson;

import static org.junit.Assert.*;

import java.io.*;
import java.util.*;
import org.junit.Test;

public class LessonsTest {
    private static final File ASSETS = new File("src/main/assets");

    private static List<Lessons.Topic> topics() throws IOException {
        return Lessons.read(new InputStreamReader(
                new FileInputStream(new File(ASSETS, "lessons.txt")), "UTF-8"));
    }

    @Test public void bundledLessonsAreComplete() throws Exception {
        Manifest m = Manifest.readIfNewer(new FileInputStream(new File(ASSETS, "manifest.txt")), 0);
        Lessons.check(topics(), m.files.keySet());
        for (Map.Entry<String, Manifest.Entry> e : m.files.entrySet())
            assertEquals(e.getKey(), e.getValue().size, new File(ASSETS, e.getKey()).length());
        for (String s : new String[]{"play", "bravo1", "bravo2", "bravo3", "again", "finish"})
            assertTrue(s, m.files.containsKey("audio/say_" + s + ".mp3"));
        for (String s : new String[]{"1f3e0", "1f50a", "1f422", "2b50", "1f3c6"})
            assertTrue(s, m.files.containsKey("img/" + s + ".png"));
    }

    @Test public void wordsInATopicCannotBeConfused() throws IOException {
        for (Lessons.Topic t : topics()) {
            Set<String> pictures = new HashSet<>(), english = new HashSet<>(), albanian = new HashSet<>();
            for (Lessons.Word w : t.words) {
                assertTrue(w.english, pictures.add(w.picture));
                assertTrue(w.english, english.add(w.english));
                assertTrue(w.english, albanian.add(w.albanian));
            }
        }
    }

    @Test public void choicesHoldTheAnswerOnceAndNoRepeats() throws IOException {
        Random random = new Random(1);
        for (Lessons.Topic t : topics())
            for (Lessons.Word w : t.words) {
                List<Lessons.Word> c = Lessons.choices(t, w, random);
                assertEquals(Lessons.CHOICES, new HashSet<>(c).size());
                assertTrue(c.contains(w));
            }
    }
}

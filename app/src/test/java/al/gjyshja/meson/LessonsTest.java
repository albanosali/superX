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

    private static void assertAsset(String path) {
        assertTrue(path, new File(ASSETS, path).length() > 500);
    }

    @Test public void everyWordHasPictureAndSound() throws IOException {
        assertEquals(15, topics().size());
        for (Lessons.Topic t : topics()) {
            assertAsset("img/" + t.picture + ".png");
            assertTrue(t.id, t.words.size() >= 6);
            for (Lessons.Word w : t.words) {
                assertAsset("img/" + w.picture + ".png");
                for (String kind : new String[]{"_en", "_slow", "_sq"})
                    assertAsset("audio/" + w.audio + kind + ".mp3");
            }
        }
        for (String s : new String[]{"play", "bravo1", "bravo2", "bravo3", "again", "finish"})
            assertAsset("audio/say_" + s + ".mp3");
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
                assertEquals(Lessons.CHOICES, c.size());
                assertEquals(Lessons.CHOICES, new HashSet<>(c).size());
                assertTrue(c.contains(w));
            }
    }
}

package al.gjyshja.meson;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.Reader;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.Set;

/** The topics and words, read from lessons.txt (made by the gjmeson project), and the picture game built from them. */
final class Lessons {
    static final int CHOICES = 3;

    static final class Word {
        String picture, english, albanian, say;
        String englishSound, slowSound, albanianSound;
    }

    static final class Topic {
        String id, picture, title;
        final List<Word> words = new ArrayList<Word>();
    }

    private Lessons() {}

    /** Refuses lessons the app could not show, before they can replace working ones. */
    static void check(List<Topic> topics, Set<String> files) throws IOException {
        if (topics.isEmpty()) throw new IOException("no topics");
        for (Topic t : topics) {
            if (t.words.size() < CHOICES) throw new IOException("too few words: " + t.id);
            need(files, picture(t.picture));
            for (Word w : t.words) {
                need(files, picture(w.picture));
                need(files, sound(w.englishSound));
                need(files, sound(w.slowSound));
                need(files, sound(w.albanianSound));
            }
        }
    }

    private static void need(Set<String> files, String name) throws IOException {
        if (!files.contains(name)) throw new IOException("missing " + name);
    }

    static String picture(String code) {
        return "img/" + code + ".png";
    }

    static String sound(String name) {
        return "audio/" + name + ".mp3";
    }

    static List<Topic> read(Reader source) throws IOException {
        List<Topic> topics = new ArrayList<Topic>();
        BufferedReader in = new BufferedReader(source);
        Topic topic = null;
        for (String line; (line = in.readLine()) != null; ) {
            line = line.trim();
            if (line.length() == 0 || line.startsWith("#")) continue;
            boolean heading = line.startsWith("=");
            String[] p = (heading ? line.substring(1) : line).split("\\|");
            for (int i = 0; i < p.length; i++) p[i] = p[i].trim();
            if (p.length < (heading ? 3 : 6) || (!heading && topic == null)) {
                throw new IOException("bad line: " + line);
            }
            if (heading) {
                topic = new Topic();
                topic.id = p[0];
                topic.picture = p[1];
                topic.title = p[2];
                topics.add(topic);
            } else {
                Word w = new Word();
                w.picture = p[0];
                w.english = p[1];
                w.albanian = p[2];
                w.say = p[3];
                w.englishSound = "en_" + p[4];
                w.slowSound = "slow_" + p[4];
                w.albanianSound = "sq_" + p[5];
                topic.words.add(w);
            }
        }
        return topics;
    }

    /** The right word and two others from the same topic, in random order. */
    static List<Word> choices(Topic topic, Word right, Random random) {
        List<Word> others = new ArrayList<Word>(topic.words);
        others.remove(right);
        Collections.shuffle(others, random);
        List<Word> result = new ArrayList<Word>(others.subList(0, CHOICES - 1));
        result.add(right);
        Collections.shuffle(result, random);
        return result;
    }
}

package al.gjyshja.meson;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.Reader;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;

/** The topics and words, read from lessons.txt, and the picture game built from them. */
final class Lessons {
    static final int CHOICES = 3;

    static final class Word {
        String audio, picture, english, albanian, say;
    }

    static final class Topic {
        String id, picture, title;
        final List<Word> words = new ArrayList<Word>();
    }

    private Lessons() {}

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
            if (heading) {
                topic = new Topic();
                topic.id = p[0];
                topic.picture = p[1];
                topic.title = p[2];
                topics.add(topic);
            } else {
                Word w = new Word();
                w.audio = topic.id + "_" + topic.words.size();
                w.picture = p[0];
                w.english = p[1];
                w.albanian = p[2];
                w.say = p[3];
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

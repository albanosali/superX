package al.gjyshja.meson;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.StateListDrawable;
import android.media.AudioManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.SystemClock;
import android.text.Layout;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;

/**
 * One path, no menus: choose a topic, look and listen to its words, then find the pictures.
 * Everything on screen is Albanian except the words being learned.
 */
public class MainActivity extends Activity {
    private static final int INK = 0xFF2B2118, SOFT = 0xFF6B5A48, WHITE = 0xFFFFFFFF;
    private static final int GREEN = 0xFF1E7B3A, BLUE = 0xFF1B5FAA, RED = 0xFFB3261E;
    private static final int PALE_GREEN = 0xFFCDEFD3, GREY = 0xFFEAE3D8;
    private static final int[] TILES = {0xFFFFE1B8, 0xFFCFE8FF, 0xFFD6F2D0, 0xFFFFD6D9, 0xFFE6DBFA};
    private static final Layout.Alignment CENTER = Layout.Alignment.ALIGN_CENTER;
    private static final Layout.Alignment LEFT = Layout.Alignment.ALIGN_NORMAL;

    private final Handler handler = new Handler();   // cleared on every new screen
    private final Handler screen = new Handler();
    private final Random random = new Random();
    private Content content;
    private List<Lessons.Topic> topics;
    private volatile boolean checking;
    private long lastCheck;
    private boolean newLessons;
    private SharedPreferences saved;
    private Sound sound;
    private FrameLayout root;
    private boolean home;
    private int homeScroll;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        setVolumeControlStream(AudioManager.STREAM_MUSIC);
        saved = getSharedPreferences("progress", Context.MODE_PRIVATE);
        sound = new Sound(this);
        use(Content.load(this, true));
        root = new FrameLayout(this);
        root.setFitsSystemWindows(true);   // keeps clear of the status and navigation bars
        root.setBackgroundColor(getResources().getColor(R.color.cream));
        setContentView(root);
        showHome();
    }

    private void use(Content loaded) {
        content = loaded;
        topics = loaded.topics;
        sound.use(loaded);
    }

    /** Looks for new lessons whenever the app is opened, at most once an hour if that worked. */
    @Override protected void onStart() {
        super.onStart();
        long now = SystemClock.elapsedRealtime();
        if (checking || (lastCheck != 0 && now - lastCheck < 3600000)) return;
        lastCheck = now;
        checking = true;
        final Context app = getApplicationContext();
        new Thread() {
            @Override public void run() {
                boolean worked = false, news = false;
                try {
                    news = Content.update(app);
                    worked = true;
                } catch (IOException e) {
                    Log.i("GjyshjaMeson", "No new lessons: " + e);
                }
                final boolean found = news, retry = !worked;
                screen.post(new Runnable() {
                    @Override public void run() {
                        checking = false;
                        if (retry) lastCheck = 0;   // try again the next time she opens the app
                        if (!found) return;
                        newLessons = true;
                        // Never change anything in the middle of a lesson, only on the first screen.
                        if (home) {
                            rememberScroll();
                            showHome();
                        }
                    }
                });
            }
        }.start();
    }

    // ---------------------------------------------------------------- screens

    private void showHome() {
        if (newLessons) {
            newLessons = false;
            use(Content.load(this, false));
        }
        LinearLayout page = column();
        page.addView(text("Çfarë do të mësojmë sot?", 30, INK, true, CENTER), row(64));

        LinearLayout list = column();
        for (int i = 0; i < topics.size(); i += 2) {
            LinearLayout pair = new LinearLayout(this);
            for (int j = i; j < i + 2; j++) {
                View tile = j < topics.size() ? topicTile(j) : new View(this);
                pair.addView(tile, cell(1));
            }
            list.addView(pair, row(190));
        }
        final ScrollView scroll = new ScrollView(this);
        scroll.addView(list);
        page.addView(scroll, share(1));
        show(page);
        home = true;
        scroll.post(new Runnable() {
            @Override public void run() { scroll.scrollTo(0, homeScroll); }
        });
    }

    private View topicTile(int index) {
        final Lessons.Topic topic = topics.get(index);
        boolean done = saved.getBoolean("done_" + topic.id, false);
        FrameLayout tile = new FrameLayout(this);
        LinearLayout inside = column();
        inside.setPadding(dp(4), dp(4), dp(4), dp(2));
        inside.addView(picture(topic.picture), share(5));
        inside.addView(text(topic.title, 24, INK, true, CENTER), share(2));
        tile.addView(inside);
        if (done) {
            FrameLayout.LayoutParams corner = new FrameLayout.LayoutParams(dp(38), dp(38),
                    Gravity.TOP | Gravity.RIGHT);
            corner.setMargins(0, dp(6), dp(6), 0);
            tile.addView(picture("2b50"), corner);
        }
        tile.setContentDescription(topic.title + (done ? ", e mbaruar" : ""));
        press(tile, TILES[(index / 2 + index) % TILES.length], new Runnable() {
            @Override public void run() {
                rememberScroll();
                showWord(topic, Math.min(saved.getInt("at_" + topic.id, 0), topic.words.size() - 1));
            }
        });
        return tile;
    }

    private void rememberScroll() {
        LinearLayout page = (LinearLayout) root.getChildAt(0);
        homeScroll = page.getChildAt(1).getScrollY();
    }

    private void showWord(final Lessons.Topic topic, final int index) {
        final Lessons.Word word = topic.words.get(index);
        saved.edit().putInt("at_" + topic.id, index).apply();

        LinearLayout page = column();
        page.addView(topBar((index + 1) + " / " + topic.words.size()), row(64));

        LinearLayout card = column();
        card.setPadding(dp(12), dp(12), dp(12), dp(8));
        // Sentences wrap onto two lines, so they get more of the card than single words do.
        boolean sentence = word.english.length() > 14;
        card.addView(picture(word.picture), share(sentence ? 5 : 9));
        card.addView(text(word.albanian, 30, SOFT, false, CENTER), share(sentence ? 4 : 3));
        card.addView(text(word.english, 50, INK, true, CENTER), share(sentence ? 5 : 4));
        card.addView(text("„" + word.say + "”", 28, BLUE, false, CENTER), share(sentence ? 4 : 2.5f));
        press(card, WHITE, listen(word.englishSound));
        page.addView(card, share(1));

        LinearLayout hear = new LinearLayout(this);
        hear.addView(button("1f50a", "Dëgjo", GREEN, listen(word.englishSound)), cell(1));
        hear.addView(button("1f422", "Ngadalë", BLUE, listen(word.slowSound)), cell(1));
        page.addView(hear, row(88));

        LinearLayout move = new LinearLayout(this);
        View back = button(null, "◄ Prapa", GREY, new Runnable() {
            @Override public void run() { showWord(topic, index - 1); }
        });
        if (index == 0) back.setVisibility(View.INVISIBLE);
        move.addView(back, cell(1));
        move.addView(button(null, "Para ►", 0xFFF6B73C, new Runnable() {
            @Override public void run() {
                if (index + 1 < topic.words.size()) showWord(topic, index + 1);
                else startGame(topic);
            }
        }), cell(1));
        page.addView(move, row(88));

        show(page);
        sound.play(word.albanianSound, word.englishSound);
    }

    private void startGame(Lessons.Topic topic) {
        List<Lessons.Word> questions = new ArrayList<Lessons.Word>(topic.words);
        Collections.shuffle(questions, random);
        showQuestion(topic, new ArrayList<Lessons.Word>(
                questions.subList(0, Math.min(6, questions.size()))), 0);
    }

    private void showQuestion(final Lessons.Topic topic, final List<Lessons.Word> questions,
                              final int index) {
        final Lessons.Word right = questions.get(index);
        LinearLayout page = column();
        page.addView(topBar((index + 1) + " / " + questions.size()), row(64));
        final FitText title = text("Dëgjo dhe gjej figurën", 26, SOFT, false, CENTER);
        page.addView(title, row(44));
        page.addView(button("1f50a", right.english, GREEN, listen(right.englishSound)), row(92));

        final boolean[] answered = {false};
        for (final Lessons.Word choice : Lessons.choices(topic, right, random)) {
            final LinearLayout option = new LinearLayout(this);
            option.setPadding(dp(12), dp(8), dp(12), dp(8));
            option.addView(picture(choice.picture), new LinearLayout.LayoutParams(0, -1, 2));
            FitText label = text(choice.albanian, 32, INK, true, LEFT);
            label.setPadding(dp(12), 0, 0, 0);
            option.addView(label, new LinearLayout.LayoutParams(0, -1, 3));
            option.setContentDescription(choice.albanian);
            press(option, WHITE, new Runnable() {
                @Override public void run() {
                    if (answered[0]) return;
                    if (choice != right) {
                        // No score and no penalty: the wrong picture just steps aside.
                        option.setVisibility(View.INVISIBLE);
                        title.setText("Provo përsëri");
                        sound.play("say_again", right.englishSound);
                        return;
                    }
                    answered[0] = true;
                    option.setBackgroundDrawable(box(PALE_GREEN, GREEN));
                    title.setText("Bravo! ✔");
                    sound.play("say_bravo" + (1 + random.nextInt(3)), right.englishSound);
                    handler.postDelayed(new Runnable() {
                        @Override public void run() {
                            if (index + 1 < questions.size()) showQuestion(topic, questions, index + 1);
                            else showFinish(topic);
                        }
                    }, 3000);
                }
            });
            page.addView(option, share(1));
        }
        show(page);
        if (index == 0) sound.play("say_play", right.englishSound);
        else sound.play(right.englishSound);
    }

    private void showFinish(final Lessons.Topic topic) {
        saved.edit().putBoolean("done_" + topic.id, true).putInt("at_" + topic.id, 0).apply();
        LinearLayout page = column();
        page.addView(picture("1f3c6"), share(3));
        page.addView(text("Urime!", 52, GREEN, true, CENTER), share(1));
        page.addView(text("E mbarove mësimin", 30, INK, false, CENTER), share(1));
        page.addView(button("1f3e0", "Mësimet", GREEN, new Runnable() {
            @Override public void run() { showHome(); }
        }), row(100));
        page.addView(button(null, "Përsërite", GREY, new Runnable() {
            @Override public void run() { showWord(topic, 0); }
        }), row(88));
        show(page);
        sound.play("say_finish");
    }

    // ---------------------------------------------------------------- pieces

    private void show(View page) {
        handler.removeCallbacksAndMessages(null);
        sound.stop();
        home = false;
        root.removeAllViews();
        root.addView(page);
    }

    private Runnable listen(final String recording) {
        return new Runnable() {
            @Override public void run() {
                sound.makeAudible();
                sound.play(recording);
            }
        };
    }

    private View topBar(String progress) {
        LinearLayout bar = new LinearLayout(this);
        bar.addView(button("1f3e0", "Mësimet", GREY, new Runnable() {
            @Override public void run() { showHome(); }
        }), cell(3));
        bar.addView(text(progress, 26, SOFT, true, CENTER), cell(2));
        return bar;
    }

    private View button(String icon, String label, int color, Runnable action) {
        LinearLayout b = new LinearLayout(this);
        b.setGravity(Gravity.CENTER);
        b.setPadding(dp(10), dp(6), dp(10), dp(6));
        if (icon != null) b.addView(picture(icon), new LinearLayout.LayoutParams(0, -1, 1));
        int ink = color == GREEN || color == BLUE ? WHITE : INK;
        b.addView(text(label, 30, ink, true, CENTER), new LinearLayout.LayoutParams(0, -1, 3));
        b.setContentDescription(label);
        press(b, color, action);
        return b;
    }

    private void press(View view, int color, final Runnable action) {
        StateListDrawable states = new StateListDrawable();
        states.addState(new int[]{android.R.attr.state_pressed}, box(darker(color), INK));
        states.addState(new int[]{android.R.attr.state_focused}, box(color, INK));
        states.addState(new int[0], box(color, 0));
        // setBackground does not exist before Android 4.1.
        view.setBackgroundDrawable(states);
        view.setFocusable(true);
        view.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { action.run(); }
        });
    }

    private Drawable box(int color, int border) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(20));
        if (border != 0) d.setStroke(dp(4), border);
        else if (color == WHITE) d.setStroke(dp(2), 0xFFE3D6C2);
        return d;
    }

    private static int darker(int c) {
        return Color.rgb(Color.red(c) * 85 / 100, Color.green(c) * 85 / 100, Color.blue(c) * 85 / 100);
    }

    private ImageView picture(String code) {
        ImageView view = new ImageView(this);
        view.setScaleType(ImageView.ScaleType.FIT_CENTER);
        try {
            InputStream in = content.open(Lessons.picture(code));
            Bitmap bitmap = BitmapFactory.decodeStream(in);
            in.close();
            view.setImageBitmap(bitmap);
        } catch (IOException e) {
            throw new IllegalStateException(code, e);
        }
        return view;
    }

    private FitText text(String value, int size, int color, boolean bold, Layout.Alignment align) {
        return new FitText(this, value, dp(size), color, bold, align);
    }

    private LinearLayout column() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    private LinearLayout.LayoutParams gap(int width, int height, float weight) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(width, height, weight);
        p.setMargins(dp(6), dp(5), dp(6), dp(5));
        return p;
    }

    /** A full-width row; heights shrink on very small screens so nothing is pushed off. */
    private LinearLayout.LayoutParams row(int height) {
        float screen = getResources().getDisplayMetrics().heightPixels / dpScale();
        float scale = Math.max(0.65f, Math.min(1.25f, screen / 680f));
        return gap(ViewGroup.LayoutParams.MATCH_PARENT, dp((int) (height * scale)), 0);
    }

    private LinearLayout.LayoutParams share(float weight) {
        return gap(ViewGroup.LayoutParams.MATCH_PARENT, 0, weight);
    }

    private LinearLayout.LayoutParams cell(float weight) {
        return gap(0, ViewGroup.LayoutParams.MATCH_PARENT, weight);
    }

    private float dpScale() {
        return getResources().getDisplayMetrics().density;
    }

    private int dp(int value) {
        return Math.round(value * dpScale());
    }

    // ---------------------------------------------------------------- phone

    @SuppressWarnings("deprecation")
    @Override public void onBackPressed() {
        if (home) super.onBackPressed();
        else showHome();
    }

    @Override protected void onPause() {
        super.onPause();
        sound.stop();
    }
}

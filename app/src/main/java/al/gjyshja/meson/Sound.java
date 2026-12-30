package al.gjyshja.meson;

import android.content.Context;
import android.content.res.AssetFileDescriptor;
import android.media.AudioManager;
import android.media.MediaPlayer;

/** Plays recordings from the app, one after the other. A new request replaces the old one. */
final class Sound {
    private final Context context;
    private MediaPlayer player;

    Sound(Context context) {
        this.context = context;
    }

    void play(final String... names) {
        stop();
        playFrom(names, 0);
    }

    private void playFrom(final String[] names, final int index) {
        if (index >= names.length) return;
        final MediaPlayer p = new MediaPlayer();
        player = p;
        try {
            AssetFileDescriptor f = context.getAssets().openFd("audio/" + names[index] + ".mp3");
            p.setAudioStreamType(AudioManager.STREAM_MUSIC);
            p.setDataSource(f.getFileDescriptor(), f.getStartOffset(), f.getLength());
            f.close();
            p.setOnCompletionListener(new MediaPlayer.OnCompletionListener() {
                @Override public void onCompletion(MediaPlayer done) {
                    if (player != p) return;
                    stop();
                    playFrom(names, index + 1);
                }
            });
            p.prepare();
            p.start();
        } catch (Exception e) {
            // The words stay on screen, so a phone that cannot play sound is still usable.
            stop();
        }
    }

    void stop() {
        if (player != null) {
            player.release();
            player = null;
        }
    }

    /** When she asks to listen but the phone is muted, turn the sound up to a clear level. */
    void makeAudible() {
        try {
            AudioManager audio = (AudioManager) context.getSystemService(Context.AUDIO_SERVICE);
            if (audio.getStreamVolume(AudioManager.STREAM_MUSIC) == 0) {
                int max = audio.getStreamMaxVolume(AudioManager.STREAM_MUSIC);
                audio.setStreamVolume(AudioManager.STREAM_MUSIC, max * 2 / 3,
                        AudioManager.FLAG_SHOW_UI);
            }
        } catch (SecurityException e) {
            // Do Not Disturb can forbid this; the volume keys still work.
        }
    }
}

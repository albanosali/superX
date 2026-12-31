package al.gjyshja.meson;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Typeface;
import android.text.Layout;
import android.text.StaticLayout;
import android.text.TextPaint;
import android.view.View;

/** Text drawn as large as its space allows, never cut off and never split inside a word. */
final class FitText extends View {
    private final TextPaint paint = new TextPaint(TextPaint.ANTI_ALIAS_FLAG);
    private final float maxSize;
    private final Layout.Alignment align;
    private String text;
    private StaticLayout layout;

    FitText(Context context, String text, float maxSizePx, int color, boolean bold,
            Layout.Alignment align) {
        super(context);
        this.maxSize = maxSizePx;
        this.align = align;
        paint.setColor(color);
        paint.setTypeface(bold ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
        setText(text);
    }

    void setText(String value) {
        text = value;
        setContentDescription(value);
        fit(getWidth(), getHeight());
        invalidate();
    }

    @Override protected void onSizeChanged(int w, int h, int oldW, int oldH) {
        fit(w, h);
    }

    private void fit(int w, int h) {
        layout = null;
        w -= getPaddingLeft() + getPaddingRight();
        h -= getPaddingTop() + getPaddingBottom();
        if (w <= 0 || h <= 0) return;
        for (float size = maxSize; ; size *= 0.94f) {
            paint.setTextSize(size);
            layout = new StaticLayout(text, paint, w, align, 1f, 0f, false);
            if (size < 8 || (layout.getHeight() <= h && longestWord() <= w)) return;
        }
    }

    private float longestWord() {
        float longest = 0;
        for (String word : text.split(" ")) longest = Math.max(longest, paint.measureText(word));
        return longest;
    }

    @Override protected void onDraw(Canvas canvas) {
        if (layout == null) return;
        int space = getHeight() - getPaddingTop() - getPaddingBottom() - layout.getHeight();
        canvas.save();
        canvas.translate(getPaddingLeft(), getPaddingTop() + space / 2f);
        layout.draw(canvas);
        canvas.restore();
    }
}

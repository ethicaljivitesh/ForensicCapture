package com.forensicacademy.forensiccapture.ui;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.util.AttributeSet;
import android.view.View;

/** Rule-of-thirds composition grid drawn over the camera preview. */
public class GridOverlayView extends View {
    private final Paint p = new Paint();

    public GridOverlayView(Context c, AttributeSet a) {
        super(c, a);
        p.setColor(Color.argb(110, 255, 255, 255));
        p.setStrokeWidth(1.5f);
    }

    @Override
    protected void onDraw(Canvas c) {
        float w = getWidth(), h = getHeight();
        for (int i = 1; i <= 2; i++) {
            c.drawLine(w * i / 3f, 0, w * i / 3f, h, p);
            c.drawLine(0, h * i / 3f, w, h * i / 3f, p);
        }
    }
}

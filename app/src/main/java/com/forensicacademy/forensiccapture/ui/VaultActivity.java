package com.forensicacademy.forensiccapture.ui;

import android.content.Intent;
import android.os.Bundle;
import android.view.View;
import android.widget.TextView;

import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.forensicacademy.forensiccapture.App;
import com.forensicacademy.forensiccapture.R;
import com.forensicacademy.forensiccapture.data.AppDatabase;
import com.forensicacademy.forensiccapture.data.EvidenceDao;
import com.forensicacademy.forensiccapture.data.EvidenceEntity;
import com.google.android.material.chip.ChipGroup;

import java.util.List;

public class VaultActivity extends BaseActivity {

    private EvidenceAdapter adapter;
    private TextView tvEmpty, tvCount;
    private String filter = null;   // null = all

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_vault);
        applyInsets(findViewById(R.id.root));
        tvEmpty = findViewById(R.id.tvEmpty);
        tvCount = findViewById(R.id.tvCount);
        findViewById(R.id.btnBack).setOnClickListener(v -> finish());

        RecyclerView list = findViewById(R.id.list);
        list.setLayoutManager(new LinearLayoutManager(this));
        adapter = new EvidenceAdapter(e -> startActivity(
                new Intent(this, EvidenceDetailActivity.class).putExtra(EvidenceDetailActivity.EXTRA_ID, e.id)));
        list.setAdapter(adapter);

        ChipGroup chips = findViewById(R.id.chips);
        chips.setOnCheckedStateChangeListener((g, ids) -> {
            if (ids.isEmpty()) return;
            int id = ids.get(0);
            filter = id == R.id.chipPhoto ? "PHOTO" : id == R.id.chipVideo ? "VIDEO" : null;
            load();
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        load();
    }

    private void load() {
        App.io().execute(() -> {
            EvidenceDao d = AppDatabase.get(this).dao();
            List<EvidenceEntity> l = filter == null ? d.all() : d.byType(filter);
            runOnUiThread(() -> {
                adapter.submit(l);
                tvEmpty.setVisibility(l.isEmpty() ? View.VISIBLE : View.GONE);
                tvCount.setText(l.size() + " item(s)");
            });
        });
    }
}

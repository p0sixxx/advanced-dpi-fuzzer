import json

import pytest

from adf import playback


def test_player_page_measures_media_progress_and_buffering():
    page = playback._player_page(playback.DEFAULT_VIDEO_ID, 15, 30).decode()
    assert '"videoId":"M7lc1UVf-VE"' in page
    assert '"duration":15' in page
    assert '"startupTimeout":30' in page
    assert 'getCurrentTime()' in page
    assert 'mediaTime - firstMediaTime >= cfg.duration' in page
    assert 'onAutoplayBlocked' in page
    assert 'buffering_ms' in page
    assert 'player_ready_ms' in page
    assert 'first_playing_state_ms' in page


@pytest.mark.parametrize('settings', [
    playback.PlaybackSettings(video_id='invalid id!'),
    playback.PlaybackSettings(duration_s=1),
    playback.PlaybackSettings(startup_timeout_s=0),
])
def test_invalid_settings_are_rejected_before_browser_start(settings):
    with pytest.raises(ValueError):
        playback.measure_youtube_playback(settings)


@pytest.mark.parametrize('verdict,code', [('played', 0), ('startup_timeout', 1), ('playback_timeout', 1)])
def test_cli_reports_browser_result(monkeypatch, capsys, verdict, code):
    def measure(settings):
        assert settings.duration_s == 10
        return {'verdict': verdict, 'real_browser': True}

    monkeypatch.setattr(playback, 'measure_youtube_playback', measure)
    assert playback.main(['--duration', '10']) == code
    assert json.loads(capsys.readouterr().out)['verdict'] == verdict


def test_watch_starts_only_after_media_clock_advances():
    m = playback._WatchMetrics(6, 10)
    assert m.feed({'video': True, 'time': 0, 'ready': 4}, 1) is None
    assert m.feed({'video': True, 'time': 0, 'ready': 4}, 2) is None
    assert m.feed({'video': True, 'time': 0, 'ready': 2}, 10) == 'startup_timeout'
    result = m.result('startup_timeout', 10, playback.DEFAULT_VIDEO_ID)
    assert result['startup_ms'] is None
    assert result['player_ready_ms'] == 1000
    assert result['playback_seconds'] == 0


def test_watch_measures_played_seconds_and_stall_duration():
    m = playback._WatchMetrics(6, 10)
    for time_s, position in [(0, 0), (1, 1), (2, 2), (3, 2), (4, 2), (5, 3), (6, 4), (7, 5)]:
        assert m.feed({'video': True, 'time': position}, time_s) is None
    assert m.feed({'video': True, 'time': 6}, 8) == 'played'
    result = m.result('played', 8, playback.DEFAULT_VIDEO_ID)
    assert result['startup_ms'] == 1000
    assert result['playback_seconds'] == 6
    assert result['buffering_events'] == 1
    assert result['buffering_ms'] == 3000


def test_watch_excludes_ads_and_reports_consent_separately():
    m = playback._WatchMetrics(6, 10)
    assert m.feed({'video': True, 'ad': True, 'time': 9}, 1) is None
    assert m.feed({'video': True, 'ad': True, 'time': 12}, 2) is None
    assert m.progress == 0 and m.first_at is None
    assert m.feed({'consent': True}, 3) == 'consent_required'


def test_watch_rejects_clock_movement_without_new_video_frames():
    m = playback._WatchMetrics(6, 10)
    assert m.feed({'video': True, 'time': 0, 'frames': 0}, 0) is None
    assert m.feed({'video': True, 'time': 1, 'frames': 0}, 1) is None
    assert m.first_at is None
    assert m.feed({'video': True, 'time': 2, 'frames': 24}, 2) is None
    assert m.first_at == 2


def test_ad_after_start_cannot_run_past_total_deadline():
    m = playback._WatchMetrics(6, 10)
    m.feed({'video': True, 'time': 0, 'frames': 0}, 0)
    m.feed({'video': True, 'time': 1, 'frames': 24}, 1)
    assert m.feed({'video': True, 'ad': True}, 31) == 'ad_timeout'


def test_paused_player_is_not_reported_as_confirmed_start_failure():
    m = playback._WatchMetrics(6, 10)
    m.feed({'video': True, 'time': 0, 'paused': True, 'frames': 0}, 1)
    assert m.feed({'video': True, 'time': 0, 'paused': True, 'frames': 0}, 10) == 'play_not_requested'
    m.play_requested = True
    assert m.feed({'video': True, 'time': 0, 'paused': True, 'frames': 0}, 11) == 'play_request_unconfirmed'
    m.feed({'video': True, 'time': 0, 'paused': False, 'frames': 0}, 12)
    assert m.feed({'video': True, 'time': 0, 'paused': True, 'frames': 0}, 13) == 'startup_timeout'


def test_missing_player_differs_from_media_start_timeout():
    m = playback._WatchMetrics(6, 10)
    assert m.feed({'video': False}, 10) == 'player_not_found'


def test_missing_video_during_playback_is_measured_as_a_stall():
    m = playback._WatchMetrics(6, 10)
    m.feed({'video': True, 'time': 0, 'frames': 0}, 0)
    m.feed({'video': True, 'time': 1, 'frames': 24}, 1)
    m.feed({'video': False}, 3)
    assert m.feed({'video': False}, 31) == 'playback_timeout'
    assert m.result('playback_timeout', 31, playback.DEFAULT_VIDEO_ID)['buffering_events'] == 1

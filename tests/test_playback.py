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

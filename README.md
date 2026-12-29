# Babbel

Babbel is a headless REST API that makes audio news bulletins. Babbel mixes news stories with station jingles. The result is an audio file that is ready for broadcast through a radio automation system.

## Overview

Babbel connects to newsroom workflows and radio automation systems. It supplies a REST API that controls bulletin generation for radio stations. Each station can have its own audio branding.

## Features

### Core Functionality
- **RESTful API** - A complete REST API with an OpenAPI 3.1 specification in `openapi.yaml`
- **Multi-station support** - Control of multiple radio stations, each with its own configuration
- **Voice management** - Multiple newsreaders, each with jingles for each station
- **Text-to-speech** - An ElevenLabs connection that makes story audio automatically; the API controls the global settings
- **Story scheduling** - A date range and a weekday schedule for each story
- **Bulletin generation** - Automatic audio mixing with a cache
- **Direct audio URLs** - Radio automation systems can get the bulletins directly

### Technical Features
- **Authentication** - Local accounts with bcrypt, or OIDC/OAuth2 (Microsoft Entra ID, Google, Okta). New local passwords need at least 8 characters with an uppercase letter, a lowercase letter and a number, and 5 failed logins lock an account for 15 minutes
- **Authorization** - Role-based access control with Casbin (admin, editor, and viewer roles)
- **Audio processing** - Audio mixing with FFmpeg and configurable mix points
- **Loudness normalization** - Audio levels that agree with EBU R128 s2 (-16 LUFS)
- **Error handling** - Error responses in the RFC 9457 Problem Details format. Every 400 and 422 response lists each rejected value in `errors[]` with `field`, `code` and `message`; see "Validation errors" in `openapi.yaml`
- **Soft delete** - You can delete stories and users temporarily, and you can restore them
- **Session management** - Sessions stored in memory on the server. The cookie holds a signed session ID, and a restart logs everyone out
- **CORS support** - Configurable cross-origin resource sharing

## Installation

Refer to [QUICKSTART.md](QUICKSTART.md) for the installation instructions.

## Newsroom Workflow

1. **Setup**: Configure the stations, the newsreaders, and the optional ElevenLabs TTS settings.
2. **Upload assets and set formats**: Upload the sounds and spoken parts a station's format requires, for the station and for each of its newsreaders, then save the format. A format of only story blocks can be saved at once.
3. **Create stories**: Upload audio files, or use text-to-speech to make them.
4. **Generate**: Babbel fills the story blocks and renders the station's format.
5. **Broadcast**: The automation systems get the bulletins through HTTP.

## Story Selection

Babbel selects stories with breaking-news priority and fair rotation. Babbel always includes breaking news when slots are open. Babbel fills the other slots with the rotation. The rotation gives each story an equal quantity of airtime.

### How it works

Babbel selects the stories for a bulletin in this sequence:

1. **Breaking news first** - Babbel selects stories with the `is_breaking` flag before all other stories. The newest start date has priority. The usual conditions (date range, weekday schedule, active status, available audio) continue to apply.
2. **Fresh stories next** - Babbel then selects the stories that did not air today. The newest start date has priority.
3. **Least-recently-used fallback** - If all stories aired today, Babbel selects the stories that aired the longest time ago.
4. **Random tiebreaker** - If stories have the same priority, Babbel makes a random selection.

After the selection, Babbel puts the stories in a random sequence. This gives a natural radio flow. The breaking-news priority controls which stories are in the bulletin. It does not control their position in the audio.

### Key characteristics

- **Daily reset** - The rotation starts again at midnight (the local timezone of the server).
- **Per-station isolation** - Each station has its own rotation. The airtime of a story on station A has no effect on its priority for station B.
- **Automatic balance** - Manual work is not necessary. Babbel divides the airtime across all stories that are not breaking news.
- **Breaking stories use slots** - The `story` blocks in the format of a station hold all stories. If breaking stories fill all blocks, Babbel does not include the other stories.

### Example (fair rotation for non-breaking stories)

Scenario: 13 stories that are not breaking news, 4 stories for each bulletin, one bulletin each hour from 07:30 to 18:30 (12 bulletins).

| Time | Pool state | Selected | Reason |
|------|------------|----------|--------|
| 07:30 | All 13 unused | 3, 2, 11, 6 | RAND() picks 4 from 13 unused |
| 08:30 | 9 unused | 8, 10, 4, 12 | RAND() picks 4 from 9 unused |
| 09:30 | 5 unused (1,5,7,9,13) | 9, 13, 5, 1 | RAND() picks 4 from 5 unused |
| 10:30 | 1 unused (7) | 7, 11, 6, 3 | 7 (last unused) + RAND() picks 3 from {2,3,6,11} at 07:30 |
| 11:30 | Oldest: 2 at 07:30 | 2, 12, 4, 8 | 2 (oldest) + RAND() picks 3 from {4,8,10,12} at 08:30 |
| 12:30 | Oldest: 10 at 08:30 | 10, 1, 13, 5 | 10 (oldest) + RAND() picks 3 from {1,5,9,13} at 09:30 |
| 13:30 | Oldest: 9 at 09:30 | 9, 6, 7, 11 | 9 (oldest) + RAND() picks 3 from {3,6,7,11} at 10:30 |
| 14:30 | Oldest: 3 at 10:30 | 3, 4, 2, 12 | 3 (oldest) + RAND() picks 3 from {2,4,8,12} at 11:30 |
| 15:30 | Oldest: 8 at 11:30 | 8, 13, 10, 1 | 8 (oldest) + RAND() picks 3 from {1,5,10,13} at 12:30 |
| 16:30 | Oldest: 5 at 12:30 | 5, 11, 9, 6 | 5 (oldest) + RAND() picks 3 from {6,7,9,11} at 13:30 |
| 17:30 | Oldest: 7 at 13:30 | 7, 2, 4, 12 | 7 (oldest) + RAND() picks 3 from {2,3,4,12} at 14:30 |
| 18:30 | Oldest: 3 at 14:30 | 3, 13, 8, 1 | 3 (oldest) + RAND() picks 3 from {1,8,10,13} at 15:30 |

**Daily totals per story:**
| Story | Times aired | Bulletins |
|-------|-------------|-----------|
| 1 | 4× | 09:30, 12:30, 15:30, 18:30 |
| 2 | 4× | 07:30, 11:30, 14:30, 17:30 |
| 3 | 4× | 07:30, 10:30, 14:30, 18:30 |
| 4 | 4× | 08:30, 11:30, 14:30, 17:30 |
| 5 | 3× | 09:30, 12:30, 16:30 |
| 6 | 4× | 07:30, 10:30, 13:30, 16:30 |
| 7 | 3× | 10:30, 13:30, 17:30 |
| 8 | 4× | 08:30, 11:30, 15:30, 18:30 |
| 9 | 3× | 09:30, 13:30, 16:30 |
| 10 | 3× | 08:30, 12:30, 15:30 |
| 11 | 4× | 07:30, 10:30, 13:30, 16:30 |
| 12 | 4× | 08:30, 11:30, 14:30, 17:30 |
| 13 | 4× | 09:30, 12:30, 15:30, 18:30 |

All 13 stories air 3 or 4 times in 12 bulletins (48 slots). The `RAND()` function makes different combinations.

## Several Newsreaders

A station can have more than one human newsreader. Each newsreader is a voice, and a user can be linked to the voice they read with (`voice_id` on the user, also returned by `GET /sessions/current`). The story audio is the recording of the story's own voice, as before. Other voices can record the story too: `POST /stories/{id}/recordings/{voice_id}` stores a recording per voice, and `GET /stories/{id}/recordings` lists the story audio and those recordings. A take of the story's own voice, or the first take of a story without audio, becomes the story audio in that voice, as an upload with `voice_id` does. Babbel decides this when it publishes the take, with the story locked, so every take lands with the voice in the path. Story audio in a voice replaces that voice's separate recording. `GET /stories?filter[needs_recording_by]={voice_id}` keeps the stories a voice has not recorded yet; with the status and date filters it lists a newsreader's work for a recording session.

The station setting `mix_voices` decides how a bulletin uses those recordings:

- **`true` (the default)** - Selection works exactly as described in [Story Selection](#story-selection), and every story plays the story audio, in its own voice. A bulletin can mix voices.
- **`false`** - Every bulletin is read by one voice. Babbel takes the voice of the weekday in the station's voice roster when it recorded enough of the scheduled stories to fill the story blocks, or no fewer than any other voice. Otherwise the voice linked to the station with the most recordings reads, and Babbel logs it and raises the `bulletin_voice:<id>` alert. Without a roster entry for the day, that voice reads without an alert. Babbel then selects only the stories the reading voice recorded, with the usual priorities, and plays the voice's station-voice assets. A breaking story the voice did not record is left out, and Babbel logs it and raises the `bulletin_breaking:<id>` alert with the story IDs.

`GET` and `PUT /stations/{id}/voice-roster` read and replace the roster, one voice per weekday. A roster voice must be linked to the station, and its station-voice cannot be deleted while the roster names it.

## Bulletin File Cleanup

Each bulletin WAV file uses approximately 15 MB. A background service deletes the old files automatically. The same retention period applies to finished job records. Bulletin records stay as an audit trail.

- The service runs at startup and then once each day. It deletes the bulletin audio files that are older than the retention period.
- The service always keeps the latest bulletin of each station.
- The service removes the files that have no database record.
- The service removes abandoned audio conversions older than 24 hours directly in `./audio/processed`: `*.processing` directories, and `*.processing.wav` files left by earlier releases. It never follows symlinks and logs each removal.
- The service removes regular files older than 24 hours from `./audio/temp` (upload and TTS inputs). It never follows symlinks or enters directories, and it refuses to sweep a temporary directory that is also the processed or output directory.
- The service removes recording files (`recording_*` in `./audio/processed`) older than 24 hours that no story recording references, such as replaced and deleted recordings.
- Set the retention period with `BABBEL_BULLETIN_RETENTION` (default: `336h` = 14 days). The value must be greater than zero.

## Bulletin Structure

Each station has a format: the ordered blocks of its bulletin and an optional bed. Read it with `GET /api/v1/stations/{id}/format` and replace it whole with `PUT`. A station without a format makes no bulletins: generation fails with `bulletin.no_format` and raises a station alert. Automation returns 409 when it has to generate, and a queued job ends `failed`.

| Block | What plays |
|---|---|
| `story` | One selected story. A bulletin needs a playable story for every `story` block, or generation fails with `bulletin.insufficient_stories` (or `bulletin.no_stories` for none). |
| `voice` | A speech asset, such as the newsreader's intro or outro. |
| `sound` | A sound asset, such as an opener or a sting. |
| `gap` | Silence of a set duration. |

A `voice` or `sound` block and the bed name a slot of the station (scope `station`) or of the station-voice of the bulletin's newsreader (scope `station_voice`). Upload the audio of a slot with `POST /api/v1/stations/{id}/assets/{slot}` or `POST /api/v1/station-voices/{id}/assets/{slot}`, with the file in `audio` and its `kind` (`speech` or `sound`). A sound asset can carry a `mix_point`, a loop (`loop_start`, `loop_end`) and a default `fade_seconds`. A missing optional asset is skipped; a missing required asset fails the bulletin with `bulletin.missing_asset`, as does any asset of the wrong kind or a bed whose lead-in needs a mix point its asset lacks.

The stories play in random order. A block starts where the previous one ends, plus its `offset` in seconds (0 when omitted, negative to overlap), so a pause is a `gap` block or a positive offset. The bed runs from its `first` to its `last` block and ends with a cut, a fade or a backtimed ending. A format that does not fit its audio fails with `bulletin.invalid_timing`, for example a block that would start before the bulletin, or a backtimed ending whose head and recorded ending do not fit between the bed's anchors. See `openapi.yaml` for every field.

## Loudness Normalization

Babbel normalizes audio to [EBU R128](https://tech.ebu.ch/docs/r/r128.pdf) with the FFmpeg `loudnorm` filter:

| Parameter | Value |
|-----------|-------|
| Integrated Loudness | -16 LUFS |
| True Peak | -1 dBTP |
| Loudness Range | 11 LU |

Babbel normalizes:
- Story audio during upload or TTS, and speech assets during upload. Two-pass `loudnorm` measures the mono downmix, then applies linear gain when possible to preserve dynamics while targeting -16 LUFS with a -1 dBTP ceiling. It uses dynamic mode when linear gain would breach that ceiling or its loudness-range constraints. Ungated clips use single-pass `loudnorm` and remain true-peak-limited. An uploaded file that is silent, or below -50 LUFS, is rejected with `422` (`errors[].field` `audio`, `errors[].code` `silent_audio`), and existing audio is kept. Silent TTS output returns `502 tts.upstream_failed`.
- The final bulletin mix, after Babbel adds the sound assets. This also runs in two passes, measured on the stereo mix, so the balance between jingle and voice survives normalization.

Babbel does not normalize sound assets. It converts them to stereo 48 kHz 16-bit PCM WAV as-is, so the level balance between speech and bed survives until the bulletin mix.

The target is -16 LUFS, not the usual -23 LUFS. Low audio levels can cause a radio automation system to start a mix point at the incorrect time. The -16 LUFS target prevents this.

### Silence trimming

Recordings often start and end with a moment of silence. Babbel keeps that silence by default, and adds the format's gaps on top of it, so the pauses between stories depend on how each recording was cut. Set `BABBEL_AUDIO_TRIM_SILENCE_DB` to remove it:

| Env var | Default | Description |
|---|---|---|
| `BABBEL_AUDIO_TRIM_SILENCE_DB` | unset | A level in dBFS from -90 to -20, for example `-50`. Babbel removes the leading and trailing story audio that stays below this level. |

Babbel trims the mono downmix before both `loudnorm` passes, so the measurement covers only the audio that stays. It compares the RMS level over 10 ms windows with the threshold, at the start and, on the reversed audio, at the end. The reversal buffers the whole story, roughly 25 MB per minute of audio during a conversion. Silence inside a story stays. Quiet audio left at either edge adds to the gap the format sets between stories.

Trimming applies to story uploads, TTS output and speech assets, not to sound assets. A file with less than 100 ms of audio left after trimming is rejected as `silent_audio`. Babbel does not trim audio that it already stored: upload the audio again, or generate it again, to trim it.

## Radio Automation Integration

### Public Endpoint (Recommended)

Use the public endpoint with an API key for automation systems that operate without personnel:

```
GET /public/stations/{id}/bulletin.wav?key=YOUR_API_KEY&max_age=3600
```

**Setup:**
1. Make a safe key: `openssl rand -hex 32`.
2. Set `BABBEL_AUTOMATION_KEY` in the environment.
3. Configure the automation system to get the URL.

**Parameters:**
- `key` - The API key (required).
- `max_age` - The maximum age of the bulletin in seconds. Use `0` for a new bulletin each time. Use `3600` for a bulletin with a maximum age of 1 hour.

**Features:**
- Session or cookie authentication is not necessary.
- If the available bulletin is too old or was created on a previous local day, Babbel makes a new bulletin.
- If no key is set, the endpoint is not available and returns 404.

### Authenticated Endpoint

Use this endpoint for systems that have session authentication:
```
GET /api/v1/stations/{station_id}/bulletins/latest
```

### Compatible Systems

- mAirList (HTTP audio source)
- RadioDJ (URL tracks)
- PlayoutONE (Network audio)
- StationPlaylist (Remote files)
- RTV AudioDownload Tool
- Each system that can get audio through HTTP

## Requirements

- Docker and Docker Compose
- 2 GB RAM minimum
- 20 GB disk space
- A Linux server (recommended)

## Configuration

### Database connection pool

Babbel opens at most 100 database connections and can keep all of them idle in the pool. It reuses a database connection for at most 7 hours. The connect timeout is 10 seconds. The read and write timeouts are 2 minutes. These deadlines also bound queries and COMMIT when the database stops answering.

### Database migrations

The schema lives in the code (`internal/database/schema.go`). When Babbel starts, before it accepts requests, it creates the tables on an empty database and applies the migrations of a new version. The `schema_migrations` table records which migrations the database has. A lock makes a second instance wait until the first has finished. The migrations may take at most 30 minutes, the lock wait included; after that Babbel stops with an error.

The database user needs the CREATE privilege for `schema_migrations` and the ALTER, INDEX, DROP and REFERENCES privileges for migrations. `GRANT ALL ON babbel.*` gives them, and so does the MySQL image for `MYSQL_USER`.

Before an update, check what the new version would do to the database. This changes nothing and stops with an error where the new version would refuse to start. It does not read the data, so it misses rows that a migration refuses, such as the duplicate voice names of [2.0](#upgrading-to-20):

```bash
docker compose pull babbel
docker compose run --rm --no-deps babbel ./babbel -check-migrations
```

A migration cannot be undone. Once a newer version has applied one, an older version that applies its own migrations does not start on that database, because it records a migration the older version does not have. Babbel 1.1 does not check this and may start against a schema it does not know. To go back, restore the pre-update backup into an empty database before starting the older Babbel version.

At startup Babbel waits up to 2 minutes for the database to accept connections, so a database that comes up after Babbel does not stop it. A second instance waits up to 1 minute for the lock. If the first is still migrating then, the second stops with an error; with a restart policy such as `restart: always` it starts again and waits once more, until the migration has finished.

Babbel 1.1 recorded no migrations. Update a database of Babbel 1.1 with Babbel 1.2 first, which records its schema as migration 1, and then with this version. Babbel refuses, without changing anything, a database that has tables other than `schema_migrations` but records no migrations.

### Upgrading to 2.0

Babbel 2.0 replaces the fixed jingle, intro and outro of a station-voice with formats and assets.

- Voice names are unique in the database. Migration 4 adds the key and fails when two voices share a name. Stop Babbel 1.x, rename voices until `SELECT name, COUNT(*) FROM voices GROUP BY name HAVING COUNT(*) > 1` returns nothing, then start 2.0.
- Formats are required. The upgrade creates none, so a station makes no bulletins until staff set its format. Until then, generation fails with `bulletin.no_format` and automation returns 409 when it has to generate. At startup the worker resumes queued and interrupted bulletin jobs, so resubmit any that fail with `bulletin.no_format` once the station has a format.
- The number of `story` blocks replaces `max_stories_per_block`, which is gone from the station API. A format with five story blocks needs five playable stories for every bulletin.
- `pause_seconds` is gone from the station API too, and the upgrade drops it: note each station's pause first if you want to keep its spacing. A format places every pause, with a `gap` block or a positive `offset`; spoken blocks without one play back to back.
- The upgrade imports the jingle, intro and outro of every station-voice as its assets `jingle`, `intro` and `outro`, with the mix point, loop and fade-out of the jingle, so nothing has to be uploaded again. Copy the old behaviour with a format that uses them: the intro and outro as `voice` blocks, the jingle as the bed and the station's old pause as the offset of every spoken block after the first. When an optional intro is missing, the first story still waits its offset.
- `DELETE /api/v1/stations/{id}` refuses a station that still has assets with 409 `station.has_dependencies`, as it already did for station-voices and bulletins. A station with bulletins cannot be deleted at all; otherwise remove its assets with `DELETE /api/v1/stations/{id}/assets/{slot}` and its station-voices first.
- The routes `/api/v1/station-voices/{id}/audio`, `/intro` and `/outro` are gone, and so are the station-voice fields for their files, URLs and durations, `mix_point`, `bed_loop` and `bed_fade_out`, with their list filters and sort keys. A request that still sends a removed field gets 400 `unknown_field`.
- `PUT /api/v1/station-voices/{id}` is gone: a station-voice keeps its station and voice, so its assets and audio URLs always belong to that pair. For another pair, create a station-voice and delete the old one.
- `DELETE /api/v1/station-voices/{id}` refuses a station-voice that still has assets with 409 `stationvoice.has_dependencies`. Remove its assets first, or name its slots in `assets` (`?assets=intro,jingle`) to delete them with the station-voice in one step.

The import runs at startup, before migration 5 drops the old columns. If a configured file is missing or a cue falls outside its recording, Babbel logs the station, voice and slot, keeps the old columns and starts without migration 5. Restore the file, upload the slot to `/api/v1/station-voices/{id}/assets/{slot}`, or delete the station-voice after removing all its assets, then restart. `-check-migrations` only reports that migration 5 is pending; the startup log names what holds it.

### Audio tools

Babbel uses FFmpeg for the audio mixing, the loudness normalization, and the audio analysis.

Babbel finds `ffmpeg` and `ffprobe` through PATH and tests them at startup with `<tool> -version`. If a tool is missing or does not operate correctly, the process stops.

### Asynchronous bulletin generation

`POST /api/v1/stations/{id}/bulletins` returns `202 Accepted` with a `Location` header pointing to `/api/v1/bulletin-jobs/{id}`. Poll that URL until the job status is `succeeded` or `failed`; a successful job carries the created `bulletin_id`. No request body is needed; only an empty body or `{}` is accepted, and any member, including `date`, returns `400` with code `unknown_field`. Every request creates a generation job; each job generates for the local day the worker runs it. A single background worker processes jobs in order; after an unclean restart, interrupted jobs are requeued automatically.

Run exactly one Babbel instance per database. Startup recovery requeues every `running` job, so a second instance would requeue jobs the first instance is still processing. Sessions also live in the memory of one instance, so a second instance would reject them.

### Text-to-speech

To enable TTS, set an ElevenLabs API key. The credentials stay in environment variables. Babbel always uses the ElevenLabs `eleven_v4` model. The voice options are in the `tts_settings` singleton row. The API gives access to these options.

| Env var | Default | Description |
|---|---|---|
| `BABBEL_ELEVENLABS_API_KEY` | unset | Enables TTS. If not set, `POST /api/v1/stories/{id}/tts` returns 501. |

The initial settings row has stability `0.80`, text normalization `auto`, no seed, and the prefix `[professional][news anchor][engaging]`. Babbel sends only `stability` in `voice_settings`.

Use `GET /api/v1/settings/tts` to see the settings. The admin, editor, and viewer roles can read them. Use `PATCH /api/v1/settings/tts` as an admin to change stability, text normalization, the seed, or `tts_style_prefix`. Babbel puts the prefix before the story text in the ElevenLabs request.

Use `GET` and `PUT /api/v1/settings/tts/pronunciations` to control the local IPA pronunciation rules. Admins and editors can save the rules. Viewers can read them. Babbel keeps the rules in its database. Babbel puts the rules in the text as `/ipa/` spans before the ElevenLabs request.

### HTTP timeouts

The server read timeout is 15s; authenticated audio uploads get 2 minutes to send their body. The write timeout is 360s. It covers the slowest synchronous route plus 2 minutes to stream audio to slow clients. An automation request may wait 120s for the station lock (then it returns 504) and spend another 120s generating. Reverse proxies must allow the same durations.

If a bulletin cannot be written completely to the automation client, Babbel logs it at error level. The stories still count as broadcast.

### Caching

Babbel sends `Cache-Control: no-store` on its API responses, so a proxy or CDN does not serve one user's session to another. Still exclude the API host from caching rules in a CDN in front of Babbel, in case it ignores that header.

### Logging

Use this environment variable to set the log level:

| Env var | Default | Description |
|---|---|---|
| `BABBEL_LOG_LEVEL` | `4` | The value 5 or higher enables debug logs. Lower values set the info level. |

Babbel writes one access log line for each request, except for a `GET /health` that succeeds. The line does not include the query string. `BABBEL_LOG_LEVEL` does not change the access log.

When Babbel maps a service error to an error response, or a bulletin job fails, the log level depends on the class of the error:

| Class | Level | Examples |
|---|---|---|
| Client error | debug | 404 for an unknown ID, 409 for a duplicate value, a resource that is in use or another state conflict, 410 for a deleted story, 422 for request data or query parameters that are not valid, for a silent audio upload, or for an uploaded file that FFmpeg cannot decode (`undecodable_audio`) |
| Operational signal | warn | 429 `tts.rate_limited` (ElevenLabs quota), 502 or 503 `tts.upstream_failed` (ElevenLabs could not be reached, rejected the credentials or the request, failed, or returned silent or undecodable audio), HTTP 409 for a story shortage (`bulletin.no_stories` or `bulletin.insufficient_stories`), a bulletin job refused because of a shortage, missing format, missing asset or invalid timing, a 404 for audio whose record exists but whose file is missing on disk |
| Server failure | error | 500 for a database error, an audio processing error, an audio file that Babbel cannot stat on disk or an unhandled error, 503 for a missing migration or seed row, 504 for a timeout, and the other failures of a bulletin job |

A client error is a problem with the request. The response tells the client what to fix, and the access log records the status. At the default level, Babbel does not write these logs. Bulletin generation can also raise a station alert for the conditions listed below. For invalid query parameters, the 422 response shows each field that is not valid, and the log line has the route and the field errors.

A client that disconnects before Babbel responds cancels the request, and the database query then fails with `context canceled`. Babbel logs this at debug level. The access log records status 499, the code that nginx uses for a request that the client closed. A canceled context that is not the request context, for example during a server shutdown, is still a server failure. A disconnect after Babbel has published new story audio does not cancel the database update. If that update fails, the new file stays published but the database may not record it. Babbel then logs the story ID, the path and the error; publish the story's audio again to record it.

An operational signal is usually not a fault of the client or of Babbel, but it can need action from an administrator. These conditions can also cause alerts, some only after repeated failures, as [Operational e-mail notifications](#operational-e-mail-notifications) describes. A request for story, asset or bulletin audio whose file is missing on disk logs the resource, the ID and the path at warn level. Once cleanup marks a bulletin as purged, a request for its audio returns 404 without this warning. During generation, a missing story or asset file on disk logs at error level. Babbel excludes a missing story from the playable count and logs a skipped optional asset at info level. The radio automation endpoint logs a bulletin file it cannot find or read at error level and raises the station's bulletin alert.

A server failure is logged; it causes an alert only when it is one of the conditions in [Operational e-mail notifications](#operational-e-mail-notifications). A story whose audio file is missing on disk logs at error level, even when the bulletin then fails with `bulletin.no_stories`. A log alert on `level=ERROR` does not fire for the client errors in this table. Babbel logs each failed ElevenLabs request once, at the level of the response Babbel returns for it, with the ElevenLabs error code and request ID when ElevenLabs sends them. ElevenLabs error responses, including rejected credentials, log at warn (an unknown voice ID at debug), not at error. Without e-mail notifications, watch the alert log or Zabbix: they show the same alerts. For an ElevenLabs error status, debug logs also show the status and the concurrency headers.

An OIDC login logs at warn level when the user cancels or the identity provider denies the user (`access_denied`), or when Babbel rejects the login, for example for an expired login state, a callback with an empty `error` value or a suspended account. Any other `error` value from the identity provider in a callback with a valid login state, for example `server_error` or `invalid_scope`, points to a problem with the provider or the client configuration and logs at error level, like a failed token exchange. The log line has the provider's `error` and `error_description` values, each cut to 1024 bytes. The message to the user does not include these values.

### Operational e-mail notifications

Babbel can send alert e-mails to administrators. Babbel sends the e-mails only through Microsoft Graph. Babbel uses the OAuth2 client-credentials flow. The tool `zwfm-aerontoolbox` uses the same flow.

Do these steps to configure the e-mails:

1. Give the Azure app registration the application permission `Mail.Send`.
2. Give admin consent to this permission.
3. Set the five optional delivery settings that follow.

| Env var | Default | Description |
|---|---:|---|
| `BABBEL_NOTIFICATIONS_EMAIL_TENANT_ID` | unset | The GUID of the Microsoft Entra tenant. |
| `BABBEL_NOTIFICATIONS_EMAIL_CLIENT_ID` | unset | The GUID of the app registration. |
| `BABBEL_NOTIFICATIONS_EMAIL_CLIENT_SECRET` | unset | The client secret of the app registration. |
| `BABBEL_NOTIFICATIONS_EMAIL_FROM_ADDRESS` | unset | The shared mailbox or user that sends the e-mails. |
| `BABBEL_NOTIFICATIONS_EMAIL_RECIPIENTS` | unset | The addresses of the administrators, with commas between them. |

To disable the e-mails, keep the five `BABBEL_NOTIFICATIONS_EMAIL_*` values empty. If the configuration is not complete or not correct, Babbel does not start.

Babbel sends alerts for these conditions only. Zabbix, `/health` and the alert log show the same ones.

| Key | Condition | Policy | Recovery |
|---|---|---|---|
| `database` | The database ping that Babbel does every minute fails. | Thresholded | The next ping that succeeds. |
| `bulletin:station:<id>` | A bulletin for the station cannot be made: a database or audio step fails or times out, a required asset is missing (`bulletin.missing_asset`) or the format does not fit its audio (`bulletin.invalid_timing`). Or the radio automation endpoint cannot find or read the bulletin file it serves. | Immediate | The next bulletin that is stored or served to the radio automation. |
| `bulletin_format:<id>` | The station has no format, so generation fails with `bulletin.no_format`. | Immediate | The next bulletin that is stored. |
| `bulletin_voice:<id>` | The station keeps each bulletin to one voice, and the voice of the day's roster recorded too few stories, so another voice reads. | Immediate | The next bulletin the rostered voice reads, a day without a roster entry, or the station mixing voices again. |
| `bulletin_breaking:<id>` | The station keeps each bulletin to one voice, and the bulletin leaves out breaking stories the reading voice did not record. | Immediate | The next bulletin that leaves out no breaking story: the voice recorded them, they stopped being breaking or scheduled, or the station mixes voices again. |
| `bulletin_shortage:<id>` | The station has fewer playable stories than story blocks, for example "2 playable stories for 3 story blocks". | Immediate | The next selection that fills every story block. |
| `tts` | ElevenLabs fails, rate limits or cannot be reached. | Thresholded | The next TTS generation that succeeds. |
| `tts:credentials` | ElevenLabs rejects the credentials. | Immediate | The next TTS generation that succeeds. |
| `mail` | An alert e-mail cannot be sent. | No e-mail; only Zabbix, `/health` and the alert log show it. | The next alert e-mail that is sent. |

An immediate condition becomes active the first time it occurs, a thresholded one when it occurs 3 times in 10 minutes. Babbel sends the alert again at most once an hour while the condition lasts, and a recovery e-mail when it stops. The subject of an alert is `[ALERT] <summary> - Babbel`. The subject of a recovery is `[RESOLVED] <summary> - Babbel`.

Babbel also sends an e-mail straight away when it cannot start, when the HTTP server stops unexpectedly, or when a part of it does not shut down cleanly. These e-mails have no recovery and do not show in Zabbix or the alert log.

Everything else only goes to the log, for example a missing story audio file, a bulletin with stories of different voices, a failed scheduler job, a broken transfer to the radio automation, a bad automation key and a locked user account. These log at warn or error level.

### Alert log

Babbel writes one JSON line to `audio/alerts.jsonl` when a condition becomes active and one when it recovers. The file is in the audio volume, so it stays when the container is replaced.

```json
{"ts":"2026-12-14T09:12:00Z","type":"alert","key":"bulletin_shortage:2","summary":"Too few stories for station 2: 0 playable stories for 3 story blocks"}
{"ts":"2026-12-14T09:40:31Z","type":"resolved","key":"bulletin_shortage:2","summary":"Enough stories for station 2"}
```

The file records transitions even when e-mail is disabled. A repeated alert e-mail for a condition that is still active adds no line. At 10 MB the file moves to `alerts.jsonl.1`, which replaces the previous one. The process log also records each transition, at error level for an alert and at info level for a recovery.

Babbel keeps the active conditions in memory. A condition that is still active when Babbel stops gets no `resolved` line, and after a restart Babbel starts without active conditions.

### Health endpoint

`GET /health` pings the database. It returns HTTP 503 with a problem response when the ping fails, and otherwise HTTP 200:

```json
{"status": "ok", "service": "babbel-api", "alerts": 1}
```

`alerts` counts the active conditions. An active condition does not change the status code, so a load balancer only takes Babbel out when the database is down. The endpoint needs no login, so it shows only the number; Zabbix, the e-mails and the alert log say which conditions are active. A call to it does not raise or resolve the `database` alert; only the ping Babbel does every minute does that.

### Monitoring with Zabbix

Babbel can push its state to Zabbix with the sender protocol, the protocol of `zabbix_sender`. Zabbix then sees whether bulletins are still being made and how many stories meet the selection rules for each station, and shows the alert conditions. This works whether or not e-mail is configured.

| Env var | Default | Description |
|---|---:|---|
| `BABBEL_ZABBIX_SERVER` | unset | The Zabbix server or proxy that accepts trapper values, as `host` or `host:port` (`[ipv6]:port`). The port defaults to `10051`. |
| `BABBEL_ZABBIX_HOST` | unset | The host name of Babbel in Zabbix. |

Keep both `BABBEL_ZABBIX_SERVER` and `BABBEL_ZABBIX_HOST` empty to disable it. If only one is set, Babbel does not start.

Import [`docs/zabbix/template.yaml`](docs/zabbix/template.yaml) (Zabbix 7.4) and link the template `Babbel by Zabbix trapper` to a host whose host name equals `BABBEL_ZABBIX_HOST`. When you import a newer version over an older one, tick "Delete missing" so items and triggers that the template dropped go away.

Every minute Babbel sends one JSON snapshot to the trapper item `babbel.status`. The template discovers the stations and the alert conditions from it, so Zabbix creates their items without further setup:

```json
{
  "stations": [{"id": 1, "name": "Radio One", "eligible": 4, "last_bulletin_age": 1800}],
  "alerts": [{"key": "bulletin_shortage:2", "summary": "Too few stories for station 2: 0 playable stories for 3 story blocks"}]
}
```

| Item key | Value |
|---|---|
| `babbel.status` | the snapshot |
| `babbel.station.eligible[<id>]` | stories a bulletin generated now could choose from; for a station with `mix_voices` off, the most stories one of its voices recorded |
| `babbel.station.last_bulletin_age[<id>]` | seconds since the latest bulletin, `-1` when there is none |
| `babbel.alert["<key>"]` | `1` while the alert condition is active, `0` after its recovery |

An alert condition is active from the occurrence that meets its policy until Babbel sees it recover, whether or not an alert e-mail went out for it. If a thresholded condition recovers and fails again while its alert e-mail is still being sent, that first new failure makes it active again, as it does for the e-mail. The summary never includes the e-mail details. Babbel keeps the conditions in memory, so a restart clears them and their items in Zabbix return to `0`. Zabbix sees the state once a minute: a condition that becomes active and recovers between two snapshots does not reach it, and a new condition gets its item from the first snapshot and its value from the next. Startup and shutdown failures only go out by e-mail. Disk space and the clock are not in the snapshot: monitor them on the host with the Zabbix agent.

When Babbel cannot read the stations from the database, the snapshot leaves out `stations`: the station items then become unsupported instead of reporting zeros.

Sending happens in the background: a Zabbix server that is down or slow never delays bulletins. Babbel logs the failed send and sends a fresh snapshot a minute later.

The template's triggers: no snapshot for 5 minutes; no station data for 5 minutes; no eligible stories for a station for 10 minutes; each active alert condition; and no bulletin for a station for more than `{$BABBEL_MAX_BULLETIN_AGE}` seconds. A station that never had a bulletin reports `-1` and also triggers it.

The last trigger only checks in the hours when a station makes bulletins. Set these macros on the host, or for one station with its ID as context, for example `{$BABBEL_BULLETIN_UNTIL:"3"}`:

| Macro | Default | Description |
|---|---:|---|
| `{$BABBEL_MAX_BULLETIN_AGE}` | `5400` | Seconds after which a missing bulletin is a problem. `0` turns the trigger off. |
| `{$BABBEL_BULLETIN_FROM}` | `080000` | Time (`HHMMSS`) from which the age is checked. Leave one bulletin interval after the first bulletin of the day. |
| `{$BABBEL_BULLETIN_UNTIL}` | `200000` | Time (`HHMMSS`) until which the age is checked. It must be later than `FROM`: a window across midnight does not work. |
| `{$BABBEL_BULLETIN_LAST_DAY}` | `7` | Last weekday that is checked: `5` checks Monday to Friday, `7` every day. |

The times are in the time zone of the Zabbix server.

## API Documentation

- **Base URL**: `/api/v1/`
- **Authentication**: Session cookies or OAuth2
- **Content Types**: `application/json` for most endpoints, `multipart/form-data` for file uploads

### Key Endpoints

```
# Authentication
POST   /api/v1/sessions              # Login
GET    /api/v1/sessions/current      # Get current user
DELETE /api/v1/sessions/current      # Logout

# Station Management  
GET    /api/v1/stations              # List stations
POST   /api/v1/stations              # Create station
PUT    /api/v1/stations/{id}         # Update station
GET    /api/v1/stations/{id}/voice-roster   # Voice per weekday
PUT    /api/v1/stations/{id}/voice-roster   # Replace the voice roster

# Story Management
GET    /api/v1/stories               # List stories (with filters)
POST   /api/v1/stories               # Create story
GET    /api/v1/stories/{id}/audio    # Download story audio
GET    /api/v1/stories/{id}/recordings              # List the recordings per voice
POST   /api/v1/stories/{id}/recordings/{voice_id}   # Upload a voice's recording
POST   /api/v1/stories/{id}/tts     # Generate audio via ElevenLabs TTS

# Settings
GET    /api/v1/settings/tts          # Inspect global ElevenLabs TTS settings
PATCH  /api/v1/settings/tts          # Update global TTS settings (admin only)
GET    /api/v1/settings/tts/pronunciations # Inspect managed pronunciation rules
PUT    /api/v1/settings/tts/pronunciations # Replace managed pronunciation rules

# Station-Voices
GET    /api/v1/station-voices              # List station-voice links
GET    /api/v1/station-voices/{id}/assets         # List the newsreader's assets
POST   /api/v1/station-voices/{id}/assets/{slot}  # Upload or replace an asset
DELETE /api/v1/station-voices/{id}/assets/{slot}  # Remove an asset

# Station formats and assets
GET    /api/v1/stations/{id}/format               # Get the bulletin format
PUT    /api/v1/stations/{id}/format               # Replace the bulletin format
GET    /api/v1/stations/{id}/assets               # List the station's assets
POST   /api/v1/stations/{id}/assets/{slot}        # Upload or replace an asset
DELETE /api/v1/stations/{id}/assets/{slot}        # Remove an asset

# Bulletin Generation
POST   /api/v1/stations/{id}/bulletins         # Queue bulletin generation (202 + polling URL)
GET    /api/v1/bulletin-jobs/{id}              # Poll generation job status
GET    /api/v1/stations/{id}/bulletins/latest  # Get latest bulletin
GET    /api/v1/bulletins/{id}/audio            # Download bulletin audio
```

## Development

### Quick Start

The development setup needs Docker Engine 25 or later and Docker Compose 2.24 or later.

```bash
git clone https://github.com/oszuidwest/zwfm-babbel.git
cd zwfm-babbel
docker compose up -d    # Start services
make db-reset           # Recreate all tables (deletes data)
export BABBEL_ENV=development BABBEL_DB_PASSWORD=babbel  # The binary does not read .env
make run                # Run development server
```

### Available Commands

```bash
# Build & Run
make build              # Build Go binary
make run                # Run development server
make docker             # Build Docker image

# Code Quality
make lint               # Run Go linters
make quality            # Tests and static analysis

# Database
make db-reset           # Recreate all tables (deletes data)
```

### Project Structure

```
cmd/babbel/             # Application entry point
internal/
  api/                  # HTTP handlers and routing
  apperrors/            # Typed application errors
  audio/                # FFmpeg audio processing
  auth/                 # Authentication and authorization
  config/               # Configuration management
  database/             # Database connection
  models/               # Data models
  monitoring/           # Status snapshot pushed to Zabbix
  notify/               # Operational alert state and e-mails (Microsoft Graph)
  repository/           # Data access layer (GORM)
  scheduler/            # Background tasks
  services/             # Business logic layer
  tts/                  # ElevenLabs text-to-speech integration
  utils/                # Shared utilities
  zabbix/               # Zabbix sender protocol client
tests/                  # Integration test suite
openapi.yaml           # API specification
```

## Tech Stack

- **Backend**: Go 1.27+ with the Gin web framework
- **Database**: MySQL 9.7 LTS with the GORM ORM
- **Audio**: FFmpeg for the audio mixing and processing
- **Authentication**: Casbin for RBAC, bcrypt for passwords
- **Testing**: Go unit tests and a Jest integration test suite
- **Deployment**: Docker and Docker Compose

## Testing

The project has Go unit tests and a full Jest integration test suite:
- **Test categories**: Authentication, permissions, stations, voices, station-voices, stories, TTS, TTS settings, bulletins, bulletin cleanup, automation, users, validation
- **Test generators**: Schema-driven generators for the CRUD, query, and validation tests
- **Coverage**: All API endpoints, RBAC, file uploads, audio processing, and security

Run the tests with:

```bash
go test ./...           # Run Go unit tests
make test-all           # Run complete integration test suite
npm test -- --verbose   # Run integration tests with detailed output
```

## Contributing

Contributions are welcome. Before you open a pull request:
1. Make sure that all tests pass (`make test-all`).
2. Make sure that the code obeys the Go best practices (`make lint`).
3. Put API changes also in `openapi.yaml`.
4. Update the related documentation.

## License

MIT License - refer to [LICENSE](LICENSE).

## Credits

Streekomroep ZuidWest made Babbel for newsroom operations at multiple local radio stations in the Netherlands.

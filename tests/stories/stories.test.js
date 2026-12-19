const fs = require('fs');
const { spawnSync } = require('child_process');
const storiesSchema = require('../lib/schemas/stories.schema');
const { generateQueryTests, generateTrashedTests } = require('../lib/generators');
const { createMySQLExecutor, sqlInteger } = require('../lib/MySQLHelper');

const NONEXISTENT_STORY_ID = 2147483647;

const STORY_LOUDNESS_TARGET_LUFS = -16.0;
const LOUDNESS_TOLERANCE_LU = 0.5;
const STORY_TRUE_PEAK_CEILING_DBTP = -1.0;
const TRUE_PEAK_TOLERANCE_DB = 0.3;

const dateFromToday = days => new Date(Date.now() + days * 86400000).toISOString().slice(0, 10);
const activeDateRange = () => ({
  start_date: dateFromToday(0),
  end_date: dateFromToday(366)
});

function runFFmpeg(args) {
  const result = spawnSync('ffmpeg', args, { encoding: 'utf8' });
  if (result.status !== 0) {
    throw new Error(`ffmpeg failed: ${result.stderr || result.stdout}`);
  }
  return `${result.stdout || ''}${result.stderr || ''}`;
}

function createQuietStoryAudioFile(outputPath) {
  runFFmpeg([
    '-f', 'lavfi',
    '-i', 'sine=frequency=1000:duration=1',
    '-af', 'volume=-24dB',
    '-ar', '44100',
    '-ac', '1',
    '-f', 'wav',
    '-y', outputPath
  ]);
}

function measureLoudness(inputPath) {
  const output = runFFmpeg([
    '-i', inputPath,
    '-af', 'loudnorm=I=-16:TP=-1:LRA=11:print_format=json',
    '-f', 'null',
    '-'
  ]);
  const start = output.indexOf('{');
  const end = output.lastIndexOf('}');
  if (start === -1 || end <= start) {
    throw new Error(`loudnorm JSON stats not found: ${output}`);
  }

  const stats = JSON.parse(output.slice(start, end + 1));
  return { integratedLUFS: Number(stats.input_i), truePeakDBTP: Number(stats.input_tp) };
}

describe('Stories', () => {
  const storyData = (voiceId, overrides = {}) => ({
    title: `Story ${Date.now()}`,
    text: 'Test content',
    voice_id: voiceId,
    status: 'active',
    weekdays: 127,
    ...overrides
  });

  const createStoryWithDeps = async (title, text, voiceName, weekdays = 127, status = 'active') => {
    const voice = await global.helpers.createVoice(global.resources, voiceName);

    const result = await global.helpers.createStory(global.resources, {
      title,
      text,
      voice_id: voice.id,
      weekdays,
      status
    });

    return { id: result.id, voiceId: voice.id };
  };

  // Every two sortable fields order some pair of fixtures oppositely, so a
  // field mapped to another field's column fails a sort test. created_at, the
  // default sort key, lists them as 2, 3, 0, 1 (newest first); id rises with
  // the fixture index. The two drafts tie on status, which still leaves every
  // other field a pair of fixtures that status orders the other way.
  // Three voices give between an interior bound; the expired story also
  // supplies distinct weekdays and a breaking flag.
  const setupQueryTestData = async () => {
    const year = new Date().getFullYear();
    const voice = await global.helpers.createVoice(global.resources, 'QueryVoice');
    const expiredVoice = await global.helpers.createVoice(global.resources, 'QueryExpiredVoice');
    const thirdVoice = await global.helpers.createVoice(global.resources, 'QueryThirdVoice');
    const fixtures = [
      // [title, status, start_date day, end_date day, created_at, updated_at]
      ['C', 'active', 2, 31, 1, 4],
      ['A', 'expired', 4, 28, 0, 6],
      ['D', 'draft', 1, 30, 3, 7],
      ['B', 'draft', 3, 29, 2, 5]
    ];
    const ids = [];
    const timestamps = [];
    for (const [index, [letter, status, startDay, endDay, createdAt, updatedAt]] of fixtures.entries()) {
      const expired = status === 'expired';
      const story = await global.helpers.createStory(global.resources, {
        title: `QueryStory${letter}_Title`,
        text: `Query test content ${letter} ${index < 3 ? 'querykeep' : 'querydrop'}`,
        voice_id: [voice.id, expiredVoice.id, thirdVoice.id, voice.id][index],
        weekdays: expired ? 31 : 127,
        is_breaking: expired,
        status,
        start_date: `${year}-01-0${startDay}`,
        end_date: `${year + 1}-12-${endDay}`
      });
      ids.push(story.id);
      timestamps.push([story.id, { created_at: createdAt, updated_at: updatedAt }]);
    }
    createMySQLExecutor().setTimestamps('stories', timestamps);
    return ids;
  };

  generateQueryTests(storiesSchema, setupQueryTestData);

  describe('Story CRUD', () => {
    let voiceId, storyId;

    beforeAll(async () => {
      const voice = await global.helpers.createVoice(global.resources, 'CrudTestVoice');
      voiceId = voice.id;

      const story = await global.helpers.createStory(global.resources, {
        title: 'CRUD Test Story',
        text: 'Initial content',
        voice_id: voiceId,
        weekdays: 127,
        status: 'active'
      });
      storyId = story.id;
    });

    test('when fetching story by ID, then returns story', async () => {
      const response = await global.api.apiCall('GET', `/stories/${storyId}`);

      expect(response.status).toBe(200);
      expect(response.data.title).toContain('CRUD Test Story');
    });

    test('when updating title and text, then persists changes', async () => {
      const response = await global.api.apiCall('PUT', `/stories/${storyId}`, {
        title: 'Updated CRUD Story',
        text: 'Updated content'
      });

      expect(response.status).toBe(200);

      const getResponse = await global.api.apiCall('GET', `/stories/${storyId}`);
      expect(getResponse.data.title).toBe('Updated CRUD Story');
    });

    test('when fetching non-existent story, then returns 404', async () => {
      const response = await global.api.apiCall('GET', '/stories/999999');

      expect(response.status).toBe(404);
    });

    // GET /stories/{id} reads no query keys, trashed included.
    test('when fetching story by ID with trashed, then returns 422', async () => {
      const response = await global.api.apiCall('GET', `/stories/${storyId}?trashed=with`);

      expect(response.status).toBe(422);
      expect(response.data.errors.map(error => [error.field, error.code])).toEqual([['trashed', 'unknown_field']]);
    });

    test('when creating with idempotency_key, then rejects it as unknown', async () => {
      const response = await global.api.apiCall('POST', '/stories', { ...storiesSchema.createValidData('RemovedKey'), idempotency_key: 'k1' });

      expect(response.status).toBe(400);
      expect(response.data.errors).toEqual([expect.objectContaining({ field: 'idempotency_key', code: 'unknown_field' })]);
    });
  });

  describe('Idempotent Updates', () => {
    // One case per repository path: UpdateByID and Restore.
    const cases = [
      ['PUT', { title: 'Idempotent title' }, { title: 'Idempotent title' }],
      ['PATCH', { deleted_at: '' }, { deleted_at: null }]
    ];

    test.each(cases)('when repeating %s %j immediately, then both requests succeed', async (method, payload, expected) => {
      const created = await global.api.apiCall('POST', '/stories', storiesSchema.createValidData('Idempotent'));
      expect(created.status).toBe(201);
      global.resources.track('stories', created.data.id);

      const first = await global.api.apiCall(method, `/stories/${created.data.id}`, payload);
      const second = await global.api.apiCall(method, `/stories/${created.data.id}`, payload);

      expect(first.status).toBe(200);
      expect(second.status).toBe(200);
      expect(second.data).toMatchObject(expected);
    });

    test.each(cases)('when sending %s %j to a missing story, then returns 404', async (method, payload) => {
      const response = await global.api.apiCall(method, '/stories/999999', payload);

      expect(response.status).toBe(404);
      expect(response.data.code).toBe('story.not_found');
    });
  });

  describe('Conditional Updates', () => {
    const createConditionalStory = async () => {
      const created = await global.api.apiCall('POST', '/stories', storiesSchema.createValidData('IfMatch'));
      expect(created.status).toBe(201);
      global.resources.track('stories', created.data.id);
      return created.data.id;
    };
    const withIfMatch = etag => ({ headers: { 'If-Match': etag } });

    test('when saving with the ETag read, then a save with an older ETag returns 412 and changes nothing', async () => {
      const id = await createConditionalStory();
      const read = await global.api.apiCall('GET', `/stories/${id}`);
      expect(read.headers.etag).toBe(`"${read.data.revision}"`);

      const first = await global.api.apiCall('PUT', `/stories/${id}`, { text: 'First edit' }, withIfMatch(read.headers.etag));
      expect(first.status).toBe(200);
      expect(first.headers.etag).toBe(`"${read.data.revision + 1}"`);

      const second = await global.api.apiCall('PUT', `/stories/${id}`, { is_breaking: true }, withIfMatch(read.headers.etag));
      expect(second.status).toBe(412);
      expect(second.data.code).toBe('story.modified');

      const after = await global.api.apiCall('GET', `/stories/${id}`);
      expect(after.data).toMatchObject({ text: 'First edit', is_breaking: false, revision: read.data.revision + 1 });
    });

    test('when listing stories, then each carries the revision of its ETag', async () => {
      const id = await createConditionalStory();
      const read = await global.api.apiCall('GET', `/stories/${id}`);
      const list = await global.api.apiCall('GET', `/stories?filter[id]=${id}`);

      expect(list.data.data).toEqual([expect.objectContaining({ id, revision: read.data.revision })]);
    });

    test('when If-Match is not an entity tag, then returns 422', async () => {
      const id = await createConditionalStory();
      const response = await global.api.apiCall('PATCH', `/stories/${id}`, { status: 'draft' }, withIfMatch('1'));

      expect(response.status).toBe(422);
      expect(response.data.errors).toEqual([expect.objectContaining({ field: 'If-Match', code: 'invalid_format' })]);
    });
  });

  describe('Story Soft Delete', () => {
    test.each([
      ['PUT title', 'PUT', '', { title: 'Changed' }],
      ['PUT start_date', 'PUT', '', { start_date: '2026-09-27' }],
      ['PATCH status', 'PATCH', '', { status: 'draft' }],
      ['POST audio', 'POST', '/audio', null]
    ])('%s distinguishes deleted and missing stories', async (name, method, suffix, body) => {
      const story = await createStoryWithDeps(name, 'To be deleted', 'WriteVoice');
      const deletion = await global.api.apiCall('DELETE', `/stories/${story.id}`);
      expect(deletion.status).toBe(204);

      for (const [id, status, code] of [[story.id, 410, 'story.deleted'], [NONEXISTENT_STORY_ID, 404, 'story.not_found']]) {
        // Audio checks the story before parsing the upload; no file is needed.
        const response = await global.api.apiCall(method, `/stories/${id}${suffix}`, body);
        expect(response.status).toBe(status);
        expect(response.data.code).toBe(code);
        if (status === 410) {
          expect(response.data.deleted_at).toEqual(expect.any(String));
          expect(Date.parse(response.data.deleted_at)).not.toBeNaN();
        } else {
          expect(response.data).not.toHaveProperty('deleted_at');
        }
      }
    });

    test.each([
      ['DELETE', null],
      ['PATCH', { deleted_at: '2026-09-26T12:00:00Z' }]
    ])('%s soft deletion is idempotent and restorable', async (method, body) => {
      const story = await createStoryWithDeps('DeleteTest', 'To be deleted', 'DeleteVoice');
      const path = `/stories/${story.id}`;
      for (let attempt = 0; attempt < 2; attempt++) {
        const response = await global.api.apiCall(method, path, body);
        expect(response.status).toBe(204);
      }
      const getResponse = await global.api.apiCall('GET', path);
      expect(getResponse.status).toBe(404);
      const missing = await global.api.apiCall(method, `/stories/${NONEXISTENT_STORY_ID}`, body);
      expect(missing.status).toBe(404);
      expect(missing.data.code).toBe('story.not_found');

      const restore = await global.api.apiCall('PATCH', path, { deleted_at: '' });
      expect(restore.status).toBe(200);
      expect(restore.data.deleted_at).toBeNull();
    });

    test('audio stays downloadable from the trash and after restoration', async () => {
      const voice = await global.helpers.createVoice(global.resources, 'Trash audio voice');
      const story = await global.helpers.createStoryWithAudio(global.resources, {
        title: 'Trash audio preview',
        voice_id: voice.id
      });
      const path = `/stories/${story.id}`;
      const download = async (url) => {
        const response = await global.api.apiCall('GET', url, null, { responseType: 'arraybuffer' });
        expect(response.status).toBe(200);
        return Buffer.from(response.data);
      };
      const before = await download(`${path}/audio`);
      expect((await global.api.apiCall('DELETE', path)).status).toBe(204);

      const trash = await global.api.apiCall('GET', `/stories?trashed=only&filter[id]=${story.id}`);
      expect(trash.status).toBe(200);
      expect(trash.data.data.map((item) => item.audio_url)).toEqual([`${path}/audio`]);
      expect((await download(trash.data.data[0].audio_url)).equals(before)).toBe(true);

      expect((await global.api.apiCall('PATCH', path, { deleted_at: '' })).status).toBe(200);
      expect((await download(`${path}/audio`)).equals(before)).toBe(true);
    });

    describe('restore with fields', () => {
      const start = dateFromToday(10);
      const end = dateFromToday(12);

      const deletedStory = async (name) => {
        const story = await global.helpers.createStory(global.resources, {
          title: name, text: 'Restore with fields', status: 'draft', is_breaking: true
        });
        const path = `/stories/${story.id}`;
        expect((await global.api.apiCall('DELETE', path)).status).toBe(204);
        return { id: story.id, path };
      };

      test('when restoring with story fields, then the story comes back with them', async () => {
        const { path } = await deletedStory('RestoreFields');
        const voice = await global.helpers.createVoice(global.resources, 'RestoredVoice');

        const restore = await global.api.apiCall('PATCH', path, {
          deleted_at: '', title: 'Restored &amp; updated', text: 'News &amp; context',
          voice_id: voice.id, status: 'active', start_date: start, end_date: end,
          weekdays: 0, is_breaking: false, metadata: { source: 'restore' }
        });

        expect(restore.status).toBe(200);
        expect(restore.data).toMatchObject({
          deleted_at: null, title: 'Restored & updated', text: 'News & context',
          voice_id: voice.id, status: 'active', start_date: start, end_date: end,
          weekdays: 0, is_breaking: false, metadata: { source: 'restore' }
        });
      });

      test('when the fields of a restore are rejected, then the story stays deleted', async () => {
        const { id, path } = await deletedStory('RestoreRejected');

        // Both dates are valid on their own, but the end lies before the start.
        const restore = await global.api.apiCall('PATCH', path, { deleted_at: '', start_date: end, end_date: start });

        expect(restore.status).toBe(422);
        expect(restore.data.errors).toEqual([expect.objectContaining({ field: 'end_date', code: 'date_order' })]);
        const trashed = await global.api.apiCall('GET', `/stories?trashed=with&filter[id]=${id}`);
        expect(trashed.data.data[0].deleted_at).toEqual(expect.any(String));
      });

      test('when a restore names a delete event, then it restores only that deletion', async () => {
        const { id, path } = await deletedStory('RestoreDeleteEvent');
        const latestDelete = async () => {
          const res = await global.api.apiCall('GET',
            `/audit-events?filter[entity_type]=story&filter[entity_id]=${id}&filter[action]=delete&sort=-id&limit=1`);
          expect(res.status).toBe(200);
          return res.data.data[0].id;
        };
        const first = await latestDelete();
        expect((await global.api.apiCall('PATCH', path, { deleted_at: '' })).status).toBe(200);
        expect((await global.api.apiCall('DELETE', path)).status).toBe(204);

        const stale = await global.api.apiCall('PATCH', path, { deleted_at: '', delete_event_id: first, title: 'Stale' });
        expect(stale.status).toBe(409);
        expect(stale.data.code).toBe('story.delete_event_mismatch');
        const trashed = await global.api.apiCall('GET', `/stories?trashed=with&filter[id]=${id}`);
        expect(trashed.data.data[0]).toMatchObject({ deleted_at: expect.any(String), title: 'RestoreDeleteEvent' });

        const current = await global.api.apiCall('PATCH', path, { deleted_at: '', delete_event_id: await latestDelete(), title: 'Back' });
        expect(current.status).toBe(200);
        expect(current.data).toMatchObject({ deleted_at: null, title: 'Back' });
        // A story that is not deleted gets the fields whatever the event.
        const active = await global.api.apiCall('PATCH', path, { deleted_at: '', delete_event_id: first, title: 'Active' });
        expect(active.status).toBe(200);
        expect(active.data.title).toBe('Active');
        const withoutRestore = await global.api.apiCall('PATCH', path, { status: 'draft', delete_event_id: first });
        expect(withoutRestore.status).toBe(422);
        expect(withoutRestore.data.errors).toEqual([expect.objectContaining({ field: 'delete_event_id', code: 'unsupported' })]);
      });
    });

    describe('trashed', () => {
      let deleted;
      let active;

      beforeAll(async () => {
        deleted = await createStoryWithDeps('Trashed', 'To be trashed', 'TrashVoice');
        active = await global.helpers.createStory(global.resources, {
          title: 'TrashedActive', text: 'Stays active', voice_id: deleted.voiceId
        });
        expect((await global.api.apiCall('DELETE', `/stories/${deleted.id}`)).status).toBe(204);
      });

      generateTrashedTests('/stories', () => `filter[id][in]=${deleted.id},${active.id}`);

      // The default scope already excludes deleted stories (documented in openapi.yaml).
      test.each([
        ['', 0],
        ['&trashed=only', 1],
        ['&trashed=with', 1]
      ])('when deleted_at null=false is combined with "%s", then matches %i', async (trashed, total) => {
        const response = await global.api.apiCall('GET', `/stories?filter[id]=${deleted.id}&filter[deleted_at][null]=false${trashed}`);
        expect(response.status).toBe(200);
        expect(response.data.total).toBe(total);
      });
    });
  });

  // Pins story examples from "List queries" in openapi.yaml; the query test
  // generator pins the remaining labels on every list endpoint.
  describe('Documented Query Semantics', () => {
    test.each([
      ['filter[status]=bad', 'filter[status]', 'invalid_choice'],
      ['filter[status][not]=bad', 'filter[status][not]', 'invalid_choice'],
      ['filter[voice_id]=null', 'filter[voice_id]', 'invalid_format'],
      ['filter[weekdays]=abc', 'filter[weekdays]', 'invalid_format'],
      ['filter[weekdays]=128', 'filter[weekdays]', 'out_of_range'],
      // An unencoded plus sign decodes as a space.
      ['filter[created_at][gte]=2024-01-15T13:30:00+01:00', 'filter[created_at][gte]', 'invalid_format'],
      // Unknown keys and degenerate lists were once ignored.
      ['page=2', 'page', 'unknown_field'],
      ['status=deleted', 'status', 'unknown_field'],
      ['status=draft', 'status', 'unknown_field'],
      ['sort=title,', 'sort', 'invalid_format'],
      ['fields=id,,title', 'fields', 'invalid_format']
    ])('when %s is invalid, then the 422 names %s', async (qs, field, code) => {
      const response = await global.api.apiCall('GET', `/stories?${qs}`);
      expect(response.status).toBe(422);
      expect(response.data.errors.map(error => [error.field, error.code])).toEqual([[field, code]]);
    });

    // The default collation ignores case; literal null is text, not SQL NULL.
    describe('literal null title', () => {
      let story;

      beforeAll(async () => {
        story = await createStoryWithDeps('null', 'Literal null title', 'NullTitleVoice');
      });

      test.each([
        'filter[title]=null',
        'filter[title]=NULL',
        'filter[title][like]=UL'
      ])('when %s is sent, then the story titled null matches', async qs => {
        const response = await global.api.apiCall('GET', `/stories?filter[id]=${story.id}&${qs}`);
        expect(response.status).toBe(200);
        expect(response.data.total).toBe(1);
      });
    });
  });

  describe('Story Scheduling', () => {
    let voiceId;

    beforeAll(async () => {
      const voice = await global.helpers.createVoice(global.resources, 'ScheduleVoice');
      voiceId = voice.id;
    });

    test('when creating a reversed date range, then rejects end_date', async () => {
      const response = await global.api.apiCall('POST', '/stories', storyData(voiceId, {
        title: `Reversed create ${Date.now()}`,
        start_date: '2026-12-31',
        end_date: '2026-01-01'
      }));

      expect(response.status).toBe(422);
      expect(response.data.errors).toEqual([
        expect.objectContaining({ field: 'end_date', code: 'date_order' })
      ]);
    });

    test('calendar dates round-trip and filter correctly', async () => {
      const story = await global.helpers.createStory(global.resources, {
        title: 'Calendar dates', text: 'Scheduled news', voice_id: voiceId,
        start_date: '2026-09-26', end_date: '2026-10-25'
      });
      const path = `/stories/${story.id}`;
      const dates = { start_date: '2026-09-26', end_date: '2026-10-25' };
      const getResponse = await global.api.apiCall('GET', path);
      expect(getResponse.status).toBe(200);
      expect(getResponse.data).toMatchObject(dates);

      for (const update of [{ start_date: '2026-09-27' }, { end_date: '2026-10-26' }]) {
        const response = await global.api.apiCall('PUT', path, update);
        Object.assign(dates, update);
        expect(response.status).toBe(200);
        expect(response.data).toMatchObject(dates);
      }

      for (const fields of ['', '&fields=id,start_date,end_date']) {
        const filter = `/stories?filter[id]=${story.id}&filter[start_date][lte]=`;
        const included = await global.api.apiCall('GET', `${filter}2026-09-27${fields}`);
        expect(included.status).toBe(200);
        expect(included.data.data).toHaveLength(1);
        expect(included.data.data[0]).toMatchObject(dates);
        const excluded = await global.api.apiCall('GET', `${filter}2026-09-26${fields}`);
        expect(excluded.status).toBe(200);
        expect(excluded.data.data).toEqual([]);
      }
    });

    test.each([
      ['both dates', { start_date: '2026-10-11', end_date: '2026-10-10' }, 'end_date'],
      ['only start_date after stored end_date', { start_date: '2026-11-01' }, 'start_date'],
      ['only end_date before stored start_date', { end_date: '2026-09-30' }, 'end_date']
    ])('when updating %s into a reversed range, then 422 names %s', async (_name, update, field) => {
      const dates = { start_date: '2026-10-01', end_date: '2026-10-31' };
      const story = await global.helpers.createStory(global.resources, {
        title: 'Reversed dates', text: 'Scheduled news', voice_id: voiceId, ...dates
      });

      const response = await global.api.apiCall('PUT', `/stories/${story.id}`, update);

      expect(response.status).toBe(422);
      expect(response.data.errors).toEqual([
        expect.objectContaining({ field, code: 'date_order' })
      ]);
      const stored = await global.api.apiCall('GET', `/stories/${story.id}`);
      expect(stored.data).toMatchObject(dates);
    });

    test('when creating future-dated story, then accepted', async () => {
      const response = await global.api.apiCall('POST', '/stories', storyData(voiceId, {
        title: `Future Story ${Date.now()}`,
        text: 'Scheduled for future',
        start_date: dateFromToday(1),
        end_date: dateFromToday(366)
      }));

      expect(response.status).toBe(201);

      global.resources.track('stories', response.data.id);
    });

    test('when creating weekend-only story, then accepted', async () => {
      const response = await global.api.apiCall('POST', '/stories', storyData(voiceId, {
        title: `Weekend Story ${Date.now()}`,
        text: 'Weekend only',
        start_date: '2024-01-01',
        end_date: '2024-12-31',
        weekdays: 65
      }));

      expect(response.status).toBe(201);

      global.resources.track('stories', response.data.id);
    });

    test('when updating weekday schedule, then persisted', async () => {
      const result = await createStoryWithDeps('WeekdayUpdate', 'Test', 'WkdyVoice');

      // 42 encodes Monday, Wednesday, and Friday.
      const response = await global.api.apiCall('PUT', `/stories/${result.id}`, { weekdays: 42 });

      expect(response.status).toBe(200);

      const getResponse = await global.api.apiCall('GET', `/stories/${result.id}`);
      expect(getResponse.data.weekdays).toBe(42);
    });
  });

  describe('Story Audio', () => {
    const testAudio = '/tmp/test_story_audio.wav';

    beforeAll(() => {
      global.helpers.createTestAudioFile(testAudio, 2);
    });

    afterAll(() => {
      global.helpers.cleanupTempFile(testAudio);
    });

    test('when uploading audio, then attached to story', async () => {
      const result = await createStoryWithDeps('AudioUpload', 'Has audio', 'AudioVoice');

      const uploadResponse = await global.api.uploadFile(`/stories/${result.id}/audio`, {}, testAudio, 'audio');

      expect(uploadResponse.status).toBe(201);

      const getResponse = await global.api.apiCall('GET', `/stories/${result.id}`);
      expect(getResponse.data.audio_file).not.toBe('');
    });

    test('when the story has no voice, then returns 409 and stores no audio', async () => {
      const story = await global.helpers.createStory(global.resources, { title: global.helpers.uniqueName('AudioNoVoice') });

      const response = await global.api.uploadFile(`/stories/${story.id}/audio`, {}, testAudio, 'audio');

      expect(response.status).toBe(409);
      expect(response.data.code).toBe('story.no_voice');
      const after = await global.api.apiCall('GET', `/stories/${story.id}`);
      expect(after.data.audio_file).toBe('');
    });

    test('when uploading a file that is not audio, then returns 422 undecodable_audio', async () => {
      const notAudio = `${global.helpers.uniqueName('/tmp/test_story_not_audio')}.mp3`;
      try {
        fs.writeFileSync(notAudio, 'this is not audio\n');
        const result = await createStoryWithDeps('NotAudio', 'Reject non-audio', 'NotAudioVoice');

        const response = await global.api.uploadFile(`/stories/${result.id}/audio`, {}, notAudio, 'audio');
        expect(response.status).toBe(422);
        expect(response.data.errors).toEqual([expect.objectContaining({ field: 'audio', code: 'undecodable_audio' })]);
        const after = await global.api.apiCall('GET', `/stories/${result.id}`);
        expect(after.data.audio_file).toBe('');
      } finally {
        global.helpers.cleanupTempFile(notAudio);
      }
    });

    // Audio downloads ignore query keys: the frontend loads /audio?v=<timestamp>
    // after replacing the audio, to bypass the browser cache.
    test('when downloading audio with a cache-busting key, then returns the file', async () => {
      const outputAudio = `${global.helpers.uniqueName('/tmp/test_story_cache_bust')}.wav`;
      try {
        const result = await createStoryWithDeps('CacheBustAudio', 'Has audio', 'CacheBustVoice');
        const uploadResponse = await global.api.uploadFile(`/stories/${result.id}/audio`, {}, testAudio, 'audio');
        expect(uploadResponse.status).toBe(201);

        expect(await global.api.downloadFile(`/stories/${result.id}/audio?v=1`, outputAudio)).toBe(200);
      } finally {
        global.helpers.cleanupTempFile(outputAudio);
      }
    });

    test('when uploading silent audio, then returns 422 and preserves existing audio', async () => {
      const prefix = global.helpers.uniqueName('/tmp/test_story_silent');
      const inputAudio = `${prefix}_input.wav`;
      const beforeAudio = `${prefix}_before.wav`;
      const afterAudio = `${prefix}_after.wav`;
      try {
        runFFmpeg(['-f', 'lavfi', '-i', 'anullsrc=r=48000:cl=mono:d=1', '-y', inputAudio]);
        const result = await createStoryWithDeps('SilentAudio', 'Reject silence', 'SilentVoice');
        const endpoint = `/stories/${result.id}/audio`;

        const validUpload = await global.api.uploadFile(endpoint, {}, testAudio, 'audio');
        expect(validUpload.status).toBe(201);
        const before = await global.api.apiCall('GET', `/stories/${result.id}`);
        expect(await global.api.downloadFile(endpoint, beforeAudio)).toBe(200);

        const replacement = await global.api.uploadFile(endpoint, {}, inputAudio, 'audio');
        expect(replacement.status).toBe(422);
        expect(replacement.data.errors).toEqual([expect.objectContaining({ field: 'audio', code: 'silent_audio' })]);
        const after = await global.api.apiCall('GET', `/stories/${result.id}`);
        expect(after.data.duration_seconds).toBe(before.data.duration_seconds);
        expect(after.data.updated_at).toBe(before.data.updated_at);
        expect(await global.api.downloadFile(endpoint, afterAudio)).toBe(200);
        expect(fs.readFileSync(afterAudio)).toEqual(fs.readFileSync(beforeAudio));
      } finally {
        for (const file of [inputAudio, beforeAudio, afterAudio]) {
          global.helpers.cleanupTempFile(file);
        }
      }
    });

    test('when uploading audio, then the answer carries the revision it made as ETag and in the body', async () => {
      const result = await createStoryWithDeps('AudioRevision', 'Revision after upload', 'RevisionVoice');
      const before = await global.api.apiCall('GET', `/stories/${result.id}`);

      const upload = await global.api.uploadFile(`/stories/${result.id}/audio`, {}, testAudio, 'audio');

      expect(upload.status).toBe(201);
      expect(upload.data.revision).toBe(before.data.revision + 1);
      expect(upload.headers.etag).toBe(`"${upload.data.revision}"`);
      const after = await global.api.apiCall('GET', `/stories/${result.id}`);
      expect(after.headers.etag).toBe(upload.headers.etag);
    });

    test('when fetching story, then audio fields present', async () => {
      const result = await createStoryWithDeps('AudioFields', 'Check fields', 'FieldsVoice');

      const response = await global.api.apiCall('GET', `/stories/${result.id}`);

      expect(response.data).toHaveProperty('audio_url');
      expect(response.data).toHaveProperty('audio_file');
    });

    test('when uploading quiet story audio, then normalizes loudness to -16 LUFS', async () => {
      const inputAudio = `/tmp/test_story_loudness_input_${Date.now()}_${process.pid}.wav`;
      const outputAudio = `/tmp/test_story_loudness_output_${Date.now()}_${process.pid}.wav`;

      try {
        createQuietStoryAudioFile(inputAudio);

        const result = await createStoryWithDeps(
          'LoudnessAudio',
          'Quiet story audio',
          'LoudnessVoice'
        );

        const uploadResponse = await global.api.uploadFile(`/stories/${result.id}/audio`, {}, inputAudio, 'audio');
        expect(uploadResponse.status).toBe(201);

        const downloadStatus = await global.api.downloadFile(`/stories/${result.id}/audio`, outputAudio);
        expect(downloadStatus).toBe(200);

        const { integratedLUFS, truePeakDBTP } = measureLoudness(outputAudio);
        expect(Math.abs(integratedLUFS - STORY_LOUDNESS_TARGET_LUFS)).toBeLessThanOrEqual(LOUDNESS_TOLERANCE_LU);
        expect(truePeakDBTP).toBeLessThanOrEqual(STORY_TRUE_PEAK_CEILING_DBTP + TRUE_PEAK_TOLERANCE_DB);
      } finally {
        global.helpers.cleanupTempFile(inputAudio);
        global.helpers.cleanupTempFile(outputAudio);
      }
    });
  });

  describe('Audio Presence Filter', () => {
    const testAudio = '/tmp/test_has_audio_filter.wav';
    // Unique prefix scopes every list query to this block's fixtures.
    const titlePrefix = `HasAudioFilter_${Date.now()}`;
    let withAudioId, withoutAudioId, nullAudioId;

    beforeAll(async () => {
      global.helpers.createTestAudioFile(testAudio, 1);

      const withAudio = await createStoryWithDeps(`${titlePrefix} uploaded`, 'With audio', 'HasAudioVoice1');
      const withoutAudio = await createStoryWithDeps(`${titlePrefix} empty`, 'Without audio', 'HasAudioVoice2');
      const nullAudio = await createStoryWithDeps(`${titlePrefix} null`, 'NULL audio', 'HasAudioVoice3');

      const uploadResponse = await global.api.uploadFile(`/stories/${withAudio.id}/audio`, {}, testAudio, 'audio');
      expect(uploadResponse.status).toBe(201);

      // SQL is needed to test NULL audio_file values; the API writes strings.
      createMySQLExecutor().execSQL(
        `UPDATE stories SET audio_file = NULL WHERE id = ${sqlInteger(nullAudio.id, 'story ID')}`
      );

      withAudioId = withAudio.id;
      withoutAudioId = withoutAudio.id;
      nullAudioId = nullAudio.id;
    });

    afterAll(() => {
      global.helpers.cleanupTempFile(testAudio);
    });

    const listScopedIds = async (hasAudio) => {
      const response = await global.api.apiCall(
        'GET',
        `/stories?filter[title][like]=${titlePrefix}&filter[has_audio]=${hasAudio}`
      );
      expect(response.status).toBe(200);
      return response.data.data.map((story) => story.id);
    };

    test('when filtering has_audio=true, then returns only stories with audio', async () => {
      expect(await listScopedIds('true')).toEqual([withAudioId]);
    });

    test('when filtering has_audio=false, then includes empty and NULL audio stories', async () => {
      expect((await listScopedIds('false')).sort()).toEqual([withoutAudioId, nullAudioId].sort());
    });

    test('when filtering has_audio with non-boolean value, then returns 422', async () => {
      const response = await global.api.apiCall('GET', '/stories?filter[has_audio]=maybe');
      expect(response.status).toBe(422);
    });

    test('when filtering has_audio ne with non-boolean value, then error reports the public ne operator', async () => {
      const response = await global.api.apiCall('GET', '/stories?filter[has_audio][ne]=maybe');
      expect(response.status).toBe(422);
      expect(response.data.errors[0].field).toBe('filter[has_audio][ne]');
    });

    test('when sorting by has_audio, then returns 422', async () => {
      const response = await global.api.apiCall('GET', '/stories?sort=has_audio');
      expect(response.status).toBe(422);
    });

    test('when filtering has_audio null=false, then error reports the public null operator', async () => {
      const response = await global.api.apiCall('GET', '/stories?filter[has_audio][null]=false');
      expect(response.status).toBe(422);
      expect(response.data.errors[0].field).toBe('filter[has_audio][null]');
    });
  });

  describe('Story Metadata', () => {
    test('when creating with metadata, then stored', async () => {
      const voice = await global.helpers.createVoice(global.resources, 'MetaVoice');

      const response = await global.api.apiCall('POST', '/stories', storyData(voice.id, {
        title: `Metadata Story ${Date.now()}`,
        text: 'Story with metadata',
        start_date: '2024-01-01',
        end_date: '2024-12-31',
        metadata: { source: 'test', priority: 'high' }
      }));

      expect(response.status).toBe(201);

      global.resources.track('stories', response.data.id);

      const getResponse = await global.api.apiCall('GET', `/stories/${response.data.id}`);
      expect(getResponse.data.metadata.source).toBe('test');
    });

    test('when updating metadata, then persisted', async () => {
      const result = await createStoryWithDeps('UpdateMeta', 'For update', 'MetaUpdVoice');

      const response = await global.api.apiCall('PUT', `/stories/${result.id}`, {
        metadata: { source: 'updated', version: 2 }
      });

      expect(response.status).toBe(200);

      const getResponse = await global.api.apiCall('GET', `/stories/${result.id}`);
      expect(getResponse.data.metadata.source).toBe('updated');
      expect(getResponse.data.metadata.version).toBe(2);
    });
  });

  describe('External identity', () => {
    const externalId = suffix => `${Date.now()}-${process.pid}-${suffix}`;
    const createExternal = fields => global.api.apiCall('POST', '/stories', { ...storiesSchema.createValidData('External'), ...fields });
    const expectCreated = response => {
      expect(response.status).toBe(201);
      global.resources.track('stories', response.data.id);
      return response.data.id;
    };

    test('when creating with an external ID and URL, then reads return them', async () => {
      const fields = { external_id: externalId('read'), external_url: 'https://example.org/wp-admin/post.php?post=1&action=edit' };
      const id = expectCreated(await createExternal(fields));

      const response = await global.api.apiCall('GET', `/stories/${id}`);
      expect(response.data).toMatchObject(fields);
    });

    test('when an external ID is taken, also by a deleted story, then returns 409', async () => {
      const fields = { external_id: externalId('taken') };
      const id = expectCreated(await createExternal(fields));

      const live = await createExternal(fields);
      expect([live.status, live.data.code]).toEqual([409, 'story.duplicate']);

      expect((await global.api.apiCall('DELETE', `/stories/${id}`)).status).toBe(204);
      const deleted = await createExternal(fields);
      expect([deleted.status, deleted.data.code]).toEqual([409, 'story.duplicate']);
    });

    test.each([
      ['case', id => id.toUpperCase()],
      ['trailing space', id => `${id} `]
    ])('when an external ID differs in %s, then it is another ID', async (_difference, change) => {
      const id = `k${externalId('exact')}`;
      const story = expectCreated(await createExternal({ external_id: id }));
      expectCreated(await createExternal({ external_id: change(id) }));

      const response = await global.api.apiCall('GET', `/stories?filter[external_id]=${id}`);
      expect(response.data.data.map(found => found.id)).toEqual([story]);
    });

    test('when filtering on an external ID with trashed=with, then finds a deleted story', async () => {
      const id = externalId('filter');
      const deleted = expectCreated(await createExternal({ external_id: id }));
      expect((await global.api.apiCall('DELETE', `/stories/${deleted}`)).status).toBe(204);

      const response = await global.api.apiCall('GET', `/stories?filter[external_id]=${id}&trashed=with`);
      expect(response.data.data.map(story => story.id)).toEqual([deleted]);
    });

    test.each([
      ['external_id', 'blank', ' '],
      ['external_id', 'too long', 'x'.repeat(101)],
      ['external_url', 'javascript', 'javascript:alert(1)'],
      ['external_url', 'too long', `https://example.org/${'x'.repeat(500)}`]
    ])('when %s is %s, then returns 422 on that field', async (field, _problem, value) => {
      const response = await createExternal({ [field]: value });

      expect(response.status).toBe(422);
      expect(response.data.errors.map(error => error.field)).toEqual([field]);
    });

    test.each([
      ['PUT', 'external_id'],
      ['PUT', 'external_url'],
      ['PATCH', 'external_id'],
      ['PATCH', 'external_url']
    ])('when sending %s with %s, then rejects it as unknown', async (method, field) => {
      const id = expectCreated(await createExternal({}));

      const response = await global.api.apiCall(method, `/stories/${id}`, { [field]: 'https://example.org/changed' });

      expect(response.status).toBe(400);
      expect(response.data.errors).toEqual([expect.objectContaining({ field, code: 'unknown_field' })]);
    });
  });

  describe('Breaking News', () => {
    let voiceId;

    beforeAll(async () => {
      const voice = await global.helpers.createVoice(global.resources, 'BreakingVoice');
      voiceId = voice.id;
    });

    test('when creating story with is_breaking=true, then persists flag', async () => {
      const response = await global.api.apiCall('POST', '/stories', storyData(voiceId, {
        title: `Breaking Story ${Date.now()}`,
        text: 'Breaking news content',
        ...activeDateRange(),
        is_breaking: true
      }));

      expect(response.status).toBe(201);
      global.resources.track('stories', response.data.id);

      const getResponse = await global.api.apiCall('GET', `/stories/${response.data.id}`);
      expect(getResponse.data.is_breaking).toBe(true);
    });

    test('when creating story without is_breaking, then defaults to false', async () => {
      const response = await global.api.apiCall('POST', '/stories', storyData(voiceId, {
        title: `Normal Story ${Date.now()}`,
        text: 'Normal news content',
        ...activeDateRange()
      }));

      expect(response.status).toBe(201);
      global.resources.track('stories', response.data.id);

      const getResponse = await global.api.apiCall('GET', `/stories/${response.data.id}`);
      expect(getResponse.data.is_breaking).toBe(false);
    });

    test('when updating is_breaking to true, then persists', async () => {
      const result = await createStoryWithDeps('BreakingUpdate', 'Test', 'BrkUpdVoice');

      const response = await global.api.apiCall('PUT', `/stories/${result.id}`, { is_breaking: true });

      expect(response.status).toBe(200);

      const getResponse = await global.api.apiCall('GET', `/stories/${result.id}`);
      expect(getResponse.data.is_breaking).toBe(true);
    });

    test('when updating is_breaking to false, then persists', async () => {
      const createResponse = await global.api.apiCall('POST', '/stories', storyData(voiceId, {
        title: `Breaking to Normal ${Date.now()}`,
        text: 'Was breaking',
        ...activeDateRange(),
        is_breaking: true
      }));
      expect(createResponse.status).toBe(201);
      global.resources.track('stories', createResponse.data.id);

      const response = await global.api.apiCall('PUT', `/stories/${createResponse.data.id}`, { is_breaking: false });

      expect(response.status).toBe(200);

      const getResponse = await global.api.apiCall('GET', `/stories/${createResponse.data.id}`);
      expect(getResponse.data.is_breaking).toBe(false);
    });

    test('when filtering by is_breaking=1, then returns only breaking stories', async () => {
      const response = await global.api.apiCall('GET', '/stories?filter[is_breaking]=1');

      expect(response.status).toBe(200);
      const stories = response.data.data || [];
      expect(stories.length).toBeGreaterThan(0);
      const allBreaking = stories.every(s => s.is_breaking === true);
      expect(allBreaking).toBe(true);
    });

    test('when filtering by is_breaking=0, then returns only non-breaking stories', async () => {
      const response = await global.api.apiCall('GET', '/stories?filter[is_breaking]=0');

      expect(response.status).toBe(200);
      const stories = response.data.data || [];
      expect(stories.length).toBeGreaterThan(0);
      const allNonBreaking = stories.every(s => s.is_breaking === false);
      expect(allNonBreaking).toBe(true);
    });

    // Generated clients send textual booleans; MySQL otherwise coerces "true"
    // to 0 and selects non-breaking stories.
    test('when filtering by is_breaking=true, then returns only breaking stories', async () => {
      const response = await global.api.apiCall('GET', '/stories?filter[is_breaking]=true');

      expect(response.status).toBe(200);
      const stories = response.data.data || [];
      expect(stories.length).toBeGreaterThan(0);
      expect(stories.every(s => s.is_breaking === true)).toBe(true);
    });

    test('when filtering by is_breaking=false, then returns only non-breaking stories', async () => {
      const response = await global.api.apiCall('GET', '/stories?filter[is_breaking]=false');

      expect(response.status).toBe(200);
      const stories = response.data.data || [];
      expect(stories.length).toBeGreaterThan(0);
      expect(stories.every(s => s.is_breaking === false)).toBe(true);
    });

    test('when filtering by is_breaking ne=false, then returns only breaking stories', async () => {
      const response = await global.api.apiCall('GET', '/stories?filter[is_breaking][ne]=false');

      expect(response.status).toBe(200);
      const stories = response.data.data || [];
      expect(stories.length).toBeGreaterThan(0);
      expect(stories.every(s => s.is_breaking === true)).toBe(true);
    });

    test('when filtering is_breaking with non-boolean value, then returns 422', async () => {
      const response = await global.api.apiCall('GET', '/stories?filter[is_breaking]=maybe');
      expect(response.status).toBe(422);
    });
  });

  describe('Status Filtering', () => {
    test('when filtering by status, then returns matching', async () => {
      await createStoryWithDeps('ActiveStory', 'Active', 'StatVoice1', 127, 'active');
      await createStoryWithDeps('DraftStory', 'Draft', 'StatVoice2', 127, 'draft');

      const response = await global.api.apiCall('GET', '/stories?filter[status]=active');

      expect(response.status).toBe(200);
      const stories = response.data.data || [];
      const allActive = stories.every(s => s.status === 'active');
      expect(allActive).toBe(true);
    });
  });
});

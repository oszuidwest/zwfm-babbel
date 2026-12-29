const fs = require('fs');
const bulletinsSchema = require('../lib/schemas/bulletins.schema');
const { generateQueryTests } = require('../lib/generators');
const { createMySQLExecutor, sqlInteger, sqlString } = require('../lib/MySQLHelper');
const { declaresQueryParameter } = require('../lib/QueryFilterContract');

describe('Bulletins', () => {
  const mysql = createMySQLExecutor();
  const stationBulletinsEndpoint = stationId => `/stations/${stationId}/bulletins`;
  const enqueueBulletin = (stationId, body) => global.api.apiCall('POST', stationBulletinsEndpoint(stationId), body);
  const postBulletinHttp = (stationId, options = {}) => global.api.http({
    method: 'post',
    url: `${global.api.apiUrl}${stationBulletinsEndpoint(stationId)}`,
    validateStatus: () => true,
    ...options
  });
  const postJsonBulletinHttp = (stationId, headers = {}, options = {}) => postBulletinHttp(stationId, {
    data: '{}',
    headers: { 'Content-Type': 'application/json', ...headers },
    ...options
  });
  const getBulletinStoryIds = async bulletinId => {
    const response = await global.api.apiCall('GET', `/bulletins/${bulletinId}/stories`);
    return {
      response,
      ids: response.data.data.map(story => story.story_id)
    };
  };
  const createStationVoiceFixture = async (stationName, voiceName, storyBlocks) => {
    const station = await global.helpers.createStation(global.resources, stationName, storyBlocks);
    const voice = await global.helpers.createVoice(global.resources, voiceName);

    const stationVoice = await global.helpers.createStationVoice(global.resources, station.id, voice.id);

    return { station, voice, stationVoice };
  };

  // Every two sortable fields order some pair of fixtures oppositely, so a
  // field mapped to another field's column fails a sort test. id rises with
  // the fixture index, station_id runs middle, low, high, low and created_at
  // uses a separate nonmonotonic permutation.
  const setupQueryTestData = async () => {
    const { station, voice } = await global.helpers.createBroadcastFixture(global.resources, {
      stationName: 'QueryBulletinStation',
      voiceName: 'QueryBulletinVoice',
      storyTitle: 'QueryBulletinStory',
      storyText: 'Query test story'
    });
    const second = await global.helpers.createStation(global.resources, 'QueryBulletinStation2');
    await global.helpers.createStationVoice(global.resources, second.id, voice.id);
    const third = await global.helpers.createStation(global.resources, 'QueryBulletinStation3');
    await global.helpers.createStationVoice(global.resources, third.id, voice.id);

    const ids = [];
    for (const stationId of [second.id, station.id, third.id, station.id]) {
      const response = await global.helpers.generateBulletin(stationId);
      // A failed fixture must fail the suite; pre-seeded rows would otherwise
      // keep the generated query tests green without exercising this data.
      expect(response.status).toBe(200);
      expect(response.data.id).toBeDefined();
      ids.push(response.data.id);
    }
    mysql.setTimestamps('bulletins', ids.map((id, index) => [id, { created_at: [1, 0, 3, 2][index] }]));
    for (const [index, id] of ids.entries()) {
      const filename = `QueryBulletin${['B', 'A', 'D', 'C'][index]}_${index < 3 ? 'querykeep' : 'querydrop'}.wav`;
      mysql.execSQL(`UPDATE bulletins SET filename=${sqlString(filename)} WHERE id=${sqlInteger(id)}`);
    }
    return ids;
  };

  generateQueryTests(bulletinsSchema, setupQueryTestData, { tiedSortField: 'station_id' });

  describe('Bulletin Generation', () => {
    let stationId;

    beforeAll(async () => {
      const { station } = await global.helpers.createBroadcastFixture(global.resources, {
        stationName: 'BulletinGenStation',
        voiceName: 'BulletinGenVoice',
        storyTitle: 'BulletinGenStory',
        storyText: 'Bulletin generation test story'
      });
      stationId = station.id;
    });

    test('when generating bulletin, then returns complete data', async () => {
      const response = await global.helpers.generateBulletin(stationId);

      expect(response.status).toBe(200);
      expect(response.data).toHaveProperty('id');
      expect(response.data).toHaveProperty('audio_url');
      expect(response.data).toHaveProperty('duration_seconds');
      expect(response.data).toHaveProperty('story_count');
      expect(response.data).toHaveProperty('filename');
    });

    test('when generating with date, then returns 400', async () => {
      const response = await enqueueBulletin(stationId, { date: '2026-10-07' });

      expect(response.status).toBe(400);
      expect(response.data.errors).toEqual([
        expect.objectContaining({ field: 'date', code: 'unknown_field' })
      ]);
    });

    test.each([
      ['when generating with missing body, then queues', () => postBulletinHttp(stationId)],
      ['when generating with non-json content type and JSON body, then queues', () => postBulletinHttp(stationId, {
        data: '{}',
        headers: { 'Content-Type': 'text/plain' }
      })]
    ])('%s', async (_name, request) => {
      const response = await request();
      expect(response.status).toBe(202);
      expect(response.data).toHaveProperty('id');
      expect(response.headers.location).toBe(`/api/v1/bulletin-jobs/${response.data.id}`);
    });

    test('when breaking stories exceed available slots, then bulletin includes only breaking stories', async () => {
      const { station, voice } = await createStationVoiceFixture('BreakingPriorityStation', 'BreakingPriorityVoice', 2);

      const [breakingStoryA, breakingStoryB, regularStory] = await global.helpers.createStoriesWithAudio(
        global.resources,
        voice.id,
        [
          { title: `BreakingPriorityA_${Date.now()}`, text: 'Breaking story A', is_breaking: true },
          { title: `BreakingPriorityB_${Date.now()}`, text: 'Breaking story B', is_breaking: true },
          { title: `BreakingPriorityRegular_${Date.now()}`, text: 'Regular story', is_breaking: false }
        ]
      );

      const bulletinResponse = await global.helpers.generateBulletin(station.id);

      expect(bulletinResponse.status).toBe(200);

      const { response: bulletinStoriesResponse, ids: includedStoryIds } = await getBulletinStoryIds(bulletinResponse.data.id);
      expect(bulletinStoriesResponse.status).toBe(200);
      expect(bulletinStoriesResponse.data.total).toBe(2);

      expect(includedStoryIds).toHaveLength(2);
      expect(includedStoryIds).toEqual(expect.arrayContaining([breakingStoryA.id, breakingStoryB.id]));
      expect(includedStoryIds).not.toContain(regularStory.id);
    });

    test('when breaking and non-breaking stories compete for slots, then breaking always included', async () => {
      // Station with 3 slots, 1 breaking + 4 non-breaking stories
      const { station, voice } = await createStationVoiceFixture('BreakingAlwaysStation', 'BreakingAlwaysVoice', 3);

      const [breakingStory] = await global.helpers.createStoriesWithAudio(
        global.resources,
        voice.id,
        [{
          title: `BreakingAlways_${Date.now()}`,
          text: 'This breaking story must always appear',
          is_breaking: true
        }]
      );

      const regularStoryIds = [];
      for (let i = 0; i < 4; i++) {
        const [story] = await global.helpers.createStoriesWithAudio(global.resources, voice.id, [{
          title: `BreakingAlwaysRegular${i}_${Date.now()}`,
          text: `Regular story ${i}`,
          is_breaking: false
        }]);
        regularStoryIds.push(story.id);
      }

      // Generate 5 bulletins - fair rotation will vary the non-breaking stories
      const runs = 5;
      for (let i = 0; i < runs; i++) {
        const bulletinResponse = await global.helpers.generateBulletin(station.id);
        expect(bulletinResponse.status).toBe(200);
        expect(bulletinResponse.data.story_count).toBe(3);

        const { ids: includedStoryIds } = await getBulletinStoryIds(bulletinResponse.data.id);

        expect(includedStoryIds).toContain(breakingStory.id);

        const nonBreakingIncluded = includedStoryIds.filter(id => id !== breakingStory.id);
        expect(nonBreakingIncluded).toHaveLength(2);
        nonBreakingIncluded.forEach(id => {
          expect(regularStoryIds).toContain(id);
        });
      }
    });

    test('when breaking story is ineligible, then excluded from bulletin despite flag', async () => {
      // Station with stories that are breaking but fail eligibility
      const { station, voice } = await createStationVoiceFixture('BreakingEligStation', 'BreakingEligVoice', 1);

      // Current weekday bitmask: Sunday=1, Monday=2, Tuesday=4, etc.
      // Use a bitmask that excludes today
      const todayBit = 1 << new Date().getDay();
      const wrongWeekdays = 127 ^ todayBit; // all days except today
      const [draftBreaking, expiredBreaking, wrongDayBreaking, eligibleStory] =
        await global.helpers.createStoriesWithAudio(global.resources, voice.id, [
          { title: `BreakingDraft_${Date.now()}`, text: 'Breaking but draft', status: 'draft', is_breaking: true },
          {
            title: `BreakingExpired_${Date.now()}`,
            text: 'Breaking but expired',
            start_date: '2020-01-01',
            end_date: '2020-12-31',
            is_breaking: true
          },
          {
            title: `BreakingWrongDay_${Date.now()}`,
            text: 'Breaking but wrong weekday',
            weekdays: wrongWeekdays,
            is_breaking: true
          },
          { title: `BreakingEligRegular_${Date.now()}`, text: 'Eligible regular story', is_breaking: false }
        ]);

      const bulletinResponse = await global.helpers.generateBulletin(station.id);

      expect(bulletinResponse.status).toBe(200);

      const { ids: includedStoryIds } = await getBulletinStoryIds(bulletinResponse.data.id);

      expect(includedStoryIds).not.toContain(draftBreaking.id);
      expect(includedStoryIds).not.toContain(expiredBreaking.id);
      expect(includedStoryIds).not.toContain(wrongDayBreaking.id);

      expect(includedStoryIds).toContain(eligibleStory.id);
    });

    test('when multiple breaking stories compete for limited slots, then newest by start_date selected', async () => {
      // Station with 2 slots, 3 breaking stories with different start_dates
      const { station, voice } = await createStationVoiceFixture('BreakingNewestStation', 'BreakingNewestVoice', 2);
      const date = daysFromToday => new Date(Date.now() + daysFromToday * 86400000).toISOString().slice(0, 10);
      const endDate = date(365);

      const [oldBreaking, midBreaking, newBreaking] = await global.helpers.createStoriesWithAudio(
        global.resources,
        voice.id,
        [
          {
            title: `BreakingOld_${Date.now()}`,
            text: 'Old breaking story',
            start_date: date(-30),
            end_date: endDate,
            is_breaking: true
          },
          {
            title: `BreakingMid_${Date.now()}`,
            text: 'Middle breaking story',
            start_date: date(-20),
            end_date: endDate,
            is_breaking: true
          },
          {
            title: `BreakingNew_${Date.now()}`,
            text: 'Newest breaking story',
            start_date: date(-10),
            end_date: endDate,
            is_breaking: true
          }
        ]
      );

      const bulletinResponse = await global.helpers.generateBulletin(station.id);

      expect(bulletinResponse.status).toBe(200);
      expect(bulletinResponse.data.story_count).toBe(2);

      const { ids: includedStoryIds } = await getBulletinStoryIds(bulletinResponse.data.id);

      expect(includedStoryIds).toContain(newBreaking.id);
      expect(includedStoryIds).toContain(midBreaking.id);
      expect(includedStoryIds).not.toContain(oldBreaking.id);
    });
  });

  describe('Bulletin Retrieval', () => {
    let bulletinId;

    beforeAll(async () => {
      const { station } = await global.helpers.createBroadcastFixture(global.resources, {
        stationName: 'BulletinRetrievalStation',
        voiceName: 'BulletinRetrievalVoice',
        storyTitle: 'BulletinRetrievalStory',
        storyText: 'Bulletin retrieval test story'
      });
      const generated = await global.helpers.generateBulletin(station.id);
      expect(generated.status).toBe(200);
      bulletinId = generated.data.id;
    });

    test('when fetching a bulletin, then returns the typed resource', async () => {
      const response = await global.api.apiCall('GET', `/bulletins/${bulletinId}`);
      const bulletin = response.data;

      expect(response.status).toBe(200);
      expect(bulletin.id).toBe(bulletinId);
      expect(typeof bulletin.id).toBe('number');
      expect(typeof bulletin.station_id).toBe('number');
      expect(typeof bulletin.station_name).toBe('string');
      expect(typeof bulletin.audio_url).toBe('string');
      expect(typeof bulletin.filename).toBe('string');
      expect(typeof bulletin.duration_seconds).toBe('number');
    });

    test('when another voice than the default one recorded the story, then the bulletin names the reader', async () => {
      const { station, voice, story } = await global.helpers.createBroadcastFixture(global.resources, { voiceName: 'Reader' });
      const other = await global.helpers.createVoice(global.resources, 'DefaultVoice');
      expect((await global.api.apiCall('PATCH', `/stories/${story.id}`, { voice_id: other.id })).status).toBe(200);

      const generated = await global.helpers.generateBulletin(station.id);

      expect(generated.status).toBe(200);
      for (const url of [`/bulletins/${generated.data.id}`, `/stations/${station.id}/bulletins/latest`]) {
        const { data } = await global.api.apiCall('GET', url);
        expect(data).toMatchObject({ voice_id: Number(voice.id), voice_name: voice.name });
      }
      const { data: list } = await global.api.apiCall('GET', `/stations/${station.id}/bulletins`);
      expect(list.data[0]).toMatchObject({ voice_id: Number(voice.id), voice_name: voice.name });
    });

    test('when fetching non-existent bulletin, then returns 404', async () => {
      const response = await global.api.apiCall('GET', '/bulletins/999999999');

      expect(response.status).toBe(404);
    });

    test('when downloading bulletin audio, then returns a non-empty WAV file', async () => {
      const downloadPath = `/tmp/test_bulletin_download_${process.pid}.wav`;
      try {
        const status = await global.api.downloadFile(`/bulletins/${bulletinId}/audio`, downloadPath);
        expect(status).toBe(200);
        expect(fs.statSync(downloadPath).size).toBeGreaterThan(1000);
      } finally {
        global.helpers.cleanupTempFile(downloadPath);
      }
    });
  });

  describe('Asynchronous Bulletin Jobs', () => {
    let stationId;

    beforeAll(async () => {
      const { station } = await global.helpers.createBroadcastFixture(global.resources, {
        stationName: 'AsyncJobStation',
        voiceName: 'AsyncJobVoice',
        storyTitle: 'AsyncJobStory',
        storyText: 'Asynchronous job test story'
      });
      stationId = station.id;
    });

    test('when generation is enqueued, then polling resolves to the created bulletin', async () => {
      const accepted = await enqueueBulletin(stationId);
      expect(accepted.status).toBe(202);
      expect(accepted.headers.location).toBe(`/api/v1/bulletin-jobs/${accepted.data.id}`);
      expect(['queued', 'running']).toContain(accepted.data.status);

      const completed = await global.helpers.waitForBulletinJob(accepted.data.id);
      expect(completed.status).toBe(200);
      expect(completed.data.status).toBe('succeeded');
      expect(completed.data.bulletin_id).toEqual(expect.any(Number));

      const bulletin = await global.api.apiCall('GET', `/bulletins/${completed.data.bulletin_id}`);
      expect(bulletin.status).toBe(200);
    });

    test('when the same generation is requested concurrently, then each request creates a job', async () => {
      const responses = await Promise.all([
        enqueueBulletin(stationId),
        enqueueBulletin(stationId),
        enqueueBulletin(stationId)
      ]);

      for (const response of responses) {
        expect(response.status).toBe(202);
      }
      const jobIds = new Set(responses.map((response) => response.data.id));
      expect(jobIds.size).toBe(responses.length);

      const completed = await Promise.all(
        responses.map((response) => global.helpers.waitForBulletinJob(response.data.id))
      );
      for (const response of completed) {
        expect(response.data.status).toBe('succeeded');
      }
    });

    test('when generation has no eligible stories, then the asynchronous job fails safely', async () => {
      const emptyStation = await global.helpers.createStation(global.resources, 'AsyncEmptyStation');
      const accepted = await enqueueBulletin(emptyStation.id);
      expect(accepted.status).toBe(202);

      const completed = await global.helpers.waitForBulletinJob(accepted.data.id);
      expect(completed.data.status).toBe('failed');
      expect(completed.data.error_code).toBe('bulletin.no_stories');
      expect(completed.data.bulletin_id).toBeNull();
    });

    test('when Accept audio/wav is requested, then directs clients to the audio endpoint', async () => {
      const response = await postJsonBulletinHttp(stationId, { 'Accept': 'audio/wav' });

      expect(response.status).toBe(406);
      expect(response.headers['content-type']).toMatch(/application\/problem\+json/);
    });

    test.each([
      'application/json;q=0',
      '*/*;q=0'
    ])('when Accept %s excludes JSON, then returns 406', async accept => {
      const response = await postJsonBulletinHttp(stationId, { 'Accept': accept });

      expect(response.status).toBe(406);
      expect(response.headers['content-type']).toMatch(/application\/problem\+json/);
    });
  });

  describe('Bulletin Stories Endpoint', () => {
    let bulletinId;

    beforeAll(async () => {
      const { station } = await global.helpers.createBroadcastFixture(global.resources, {
        stationName: 'BulletinStoriesEndpoint',
        voiceName: 'BulletinStoriesVoice',
        storyTitle: 'BulletinStoriesStory',
        storyText: 'Bulletin stories endpoint test'
      });

      const response = await global.helpers.generateBulletin(station.id);
      expect(response.status).toBe(200);
      bulletinId = response.data.id;
    });

    test('when called with only pagination, then returns 200', async () => {
      const response = await global.api.apiCall('GET', `/bulletins/${bulletinId}/stories?limit=10&offset=0`);

      expect(response.status).toBe(200);
      expect(response.data).toHaveProperty('data');
    });

    test.each([
      ['when called with filter, then returns 422', 'filter[story_id]=1'],
      ['when called with sort, then returns 422', 'sort=story_order'],
      ['when called with fields, then returns 422', 'fields=id,story_id'],
      ['when called with search, then returns 422', 'search=anything'],
      ['when called with trashed, then returns 422', 'trashed=only']
    ])('%s', async (_name, query) => {
      const response = await global.api.apiCall('GET', `/bulletins/${bulletinId}/stories?${query}`);
      expect(response.status).toBe(422);
    });

    // Unknown keys fail before the pagination-only check; degenerate lists
    // fail in shared parsing.
    test.each([
      ['foo=1', [['foo', 'unknown_field']]],
      ['page=2&sort=story_order', [['page', 'unknown_field']]],
      ['sort=,', [['sort', 'invalid_format']]]
    ])('when called with %s, then the 422 names %j', async (query, errors) => {
      const response = await global.api.apiCall('GET', `/bulletins/${bulletinId}/stories?${query}`);
      expect(response.status).toBe(422);
      expect(response.data.errors.map(error => [error.field, error.code])).toEqual(errors);
    });
  });

  describe('Station Bulletin Endpoints', () => {
    let stationId;
    let stationName;
    let storyId;
    let bulletin;

    beforeAll(async () => {
      const { station, story } = await global.helpers.createBroadcastFixture(global.resources, {
        stationName: 'StationBulletinEndpoint',
        voiceName: 'StationBulletinVoice',
        storyTitle: 'StationBulletinStory',
        storyText: 'Station endpoint test story'
      });
      stationId = station.id;
      stationName = station.name;
      storyId = story.id;

      const response = await global.helpers.generateBulletin(stationId);
      expect(response.status).toBe(200);
      bulletin = response.data;
    });

    // Bulletins have no soft deletion, so nested bulletin lists neither declare
    // nor accept trashed.
    test.each([
      ['/stations/{id}/bulletins', () => stationId],
      ['/stories/{id}/bulletins', () => storyId]
    ])('when listing %s with trashed=only, then returns a trashed 422', async (template, id) => {
      expect(declaresQueryParameter(template, 'trashed')).toBe(false);
      const response = await global.api.apiCall('GET', `${template.replace('{id}', id())}?trashed=only`);
      expect(response.status).toBe(422);
      expect(response.data.errors[0].field).toBe('trashed');
    });

    // Nested bulletin lists search only bulletin filenames, within the parent:
    // this fixture's exact filename lists just its bulletin, and
    // the station name, which no filename contains, lists none.
    test.each([
      ['/stations/{id}/bulletins', () => stationId],
      ['/stories/{id}/bulletins', () => storyId]
    ])('when searching %s, then lists only its bulletins with matching filenames', async (template, id) => {
      expect(declaresQueryParameter(template, 'search')).toBe(true);
      const search = term => global.api.apiCall('GET', `${template.replace('{id}', id())}?search=${encodeURIComponent(term)}`);

      const matching = await search(bulletin.filename);
      expect(matching.status).toBe(200);
      expect(matching.data).toMatchObject({ total: 1, data: [{ id: bulletin.id }] });

      const unmatched = await search(stationName);
      expect(unmatched.status).toBe(200);
      expect(unmatched.data).toMatchObject({ total: 0, data: [] });
    });

    test.each([
      ['/stations/{id}/bulletins', () => stationId],
      ['/stories/{id}/bulletins', () => storyId]
    ])('when listing %s with an unknown key, then the 422 names it', async (template, id) => {
      const response = await global.api.apiCall('GET', `${template.replace('{id}', id())}?page=2`);
      expect(response.status).toBe(422);
      expect(response.data.errors.map(error => [error.field, error.code])).toEqual([['page', 'unknown_field']]);
    });

    test('when listing station bulletins, then returns data', async () => {
      const response = await global.api.apiCall('GET', `/stations/${stationId}/bulletins`);

      expect(response.status).toBe(200);
      expect(response.data).toHaveProperty('data');
    });

    test('when requesting the latest bulletin, then returns a single resource', async () => {
      const response = await global.api.apiCall('GET', `/stations/${stationId}/bulletins/latest`);
      expect(response.status).toBe(200);
      expect(response.data).not.toHaveProperty('data');
      expect(response.data).toHaveProperty('id');
    });

    test('when requesting the latest bulletin with limit, then returns 422', async () => {
      const response = await global.api.apiCall('GET', `/stations/${stationId}/bulletins/latest?limit=1`);
      expect(response.status).toBe(422);
      expect(response.data.errors.map(error => [error.field, error.code])).toEqual([['limit', 'unknown_field']]);
    });

    test('when limiting the list to one, then keeps the list envelope', async () => {
      const response = await global.api.apiCall('GET', `/stations/${stationId}/bulletins?limit=1`);
      expect(response.status).toBe(200);
      expect(response.data).toHaveProperty('data');
      expect(response.data.data).toHaveLength(1);
    });

    // The handler answers latest before the parser rejects unknown keys.
    test('when using the removed latest parameter, then returns 422 with migration guidance', async () => {
      const response = await global.api.apiCall('GET', `/stations/${stationId}/bulletins?latest=true&page=2`);
      expect(response.status).toBe(422);
      expect(response.data.detail).toContain('/stations/{id}/bulletins/latest');
      expect(response.data.errors.map(error => [error.field, error.code])).toEqual([['latest', 'unsupported']]);
    });
  });

  describe('Bulletin Error Cases', () => {
    test.each([
      ['when station non-existent, then returns 404', 'POST', '/stations/99999/bulletins', {}],
      ['when bulletin audio non-existent, then returns 404', 'GET', '/bulletins/99999/audio', undefined],
      ['when bulletin job non-existent, then returns 404', 'GET', '/bulletin-jobs/99999', undefined]
    ])('%s', async (_name, method, endpoint, body) => {
      const response = await global.api.apiCall(method, endpoint, body);
      expect(response.status).toBe(404);
    });
  });

  describe('Bulletin History', () => {
    test('when filtering by date-time, then bounds and every spelling of an instant select the right rows', async () => {
      const station = await global.helpers.createStation(global.resources, 'BulletinRangeStation');

      const stationId = sqlInteger(station.id, 'station ID');
      const suffix = `${Date.now()}_${process.pid}`;
      const rows = [
        {
          filename: `range_semantics_before_${suffix}.wav`,
          createdAt: '2024-01-09 12:00:00'
        },
        {
          filename: `range_semantics_inside_${suffix}.wav`,
          createdAt: '2024-01-15 12:00:00'
        },
        {
          filename: `range_semantics_after_${suffix}.wav`,
          createdAt: '2024-01-21 12:00:00'
        }
      ];
      const [, insideFilename, afterFilename] = rows.map(row => row.filename);
      const filenameList = rows.map(row => sqlString(row.filename)).join(', ');

      const lowerBound = '2024-01-10 00:00:00';
      const upperBound = '2024-01-20 23:59:59';

      const values = rows.map(row => (
        `(${stationId}, ${sqlString(row.filename)}, ${sqlString(row.filename)}, ${sqlString(row.createdAt)})`
      )).join(',');
      const list = async filters => {
        const response = await global.api.apiCall(
          'GET',
          `/bulletins?filter[station_id]=${stationId}&${filters}&sort=created_at&limit=10`
        );
        expect(response.status).toBe(200);
        return response.data.data || [];
      };

      try {
        mysql.execSQL(`INSERT INTO bulletins (station_id, filename, audio_file, created_at) VALUES ${values}`);

        // Track inserted IDs in ResourceManager as a safety net: if this test
        // aborts (timeout, signal) before the finally DELETE runs, global
        // teardown still removes these rows. The finally DELETE is the primary
        // cleanup path; tracking is defense-in-depth.
        const insertedIds = mysql.execSQL(
          `SELECT id FROM bulletins WHERE station_id = ${stationId} AND filename IN (${filenameList})`,
          { silent: true }
        ).trim().split('\n').map(value => Number(value.trim()));
        expect(insertedIds).toHaveLength(rows.length);
        insertedIds.forEach(id => {
          expect(Number.isSafeInteger(id)).toBe(true);
          global.resources.track('bulletins', id);
        });

        const inside = await list(`filter[created_at][gte]=${encodeURIComponent(lowerBound)}&filter[created_at][lte]=${encodeURIComponent(upperBound)}`);
        expect(inside.map(b => b.filename)).toEqual([insideFilename]);

        // Spell the API instant with Z, zero and positive offsets, and local time.
        // The stack's non-UTC zone makes a misread offset miss the row.
        const utc = new Date(inside[0].created_at).toISOString().replace('.000Z', 'Z');
        const plusOne = new Date(Date.parse(utc) + 3600 * 1000).toISOString().replace('.000Z', '+01:00');
        for (const value of [utc, utc.replace('Z', '+00:00'), plusOne, rows[1].createdAt]) {
          expect((await list(`filter[created_at][eq]=${encodeURIComponent(value)}`)).map(b => b.filename)).toEqual([insideFilename]);
        }

        // A comma fraction must not be truncated to the whole second.
        expect((await list(`filter[created_at][gte]=${encodeURIComponent(`${rows[1].createdAt},5`)}`)).map(b => b.filename)).toEqual([afterFilename]);
      } finally {
        mysql.execSQL(`DELETE FROM bulletins WHERE station_id = ${stationId} AND filename IN (${filenameList})`);
      }
    });

    // The database session binds times in UTC, so the bindable year range 1
    // to 9999 is checked after conversion to UTC.
    test.each([
      ['0001-01-01T00:00:00+14:00'],
      ['9999-12-31T23:30:00-01:00']
    ])('when filter[created_at][gte]=%s leaves the bindable year range in UTC, then returns 422', async value => {
      const response = await global.api.apiCall('GET', `/bulletins?filter[created_at][gte]=${encodeURIComponent(value)}`);
      expect(response.status).toBe(422);
      expect(response.data.errors[0].field).toBe('filter[created_at][gte]');
    });
  });
});

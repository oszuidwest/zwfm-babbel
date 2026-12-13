const fs = require('fs');
const { execFileSync } = require('child_process');
const stationVoicesSchema = require('../lib/schemas/station-voices.schema');
const { generateCrudTests, generateQueryTests, generateValidationTests } = require('../lib/generators');
const { createMySQLExecutor } = require('../lib/MySQLHelper');

describe('Station-Voices', () => {
  const createDependencies = async () => {
    const station = await global.helpers.createStation(global.resources, `SVDep_${Date.now()}`);
    const voice = await global.helpers.createVoice(global.resources, `SVDep_${Date.now()}`);
    return {
      station_id: station.id,
      voice_id: voice.id
    };
  };

  // Every two sortable fields order some pair of fixtures oppositely, so a
  // field mapped to another field's column fails a sort test. id, the default
  // sort key, rises with the fixture index; station and voice ids rise with
  // their index in stations and voices.
  const setupQueryTestData = async () => {
    const stations = [];
    const voices = [];
    for (let n = 1; n <= 4; n++) {
      stations.push(await global.helpers.createStation(global.resources, `QueryStation${n}`));
      voices.push(await global.helpers.createVoice(global.resources, `QueryVoice${n}`));
    }

    const fixtures = [
      // [station index, voice index, mix_point, created_at, updated_at]
      [2, 1, 2.5, 1, 4],
      [0, 3, 3.0, 0, 6],
      [3, 0, 1.0, 3, 7],
      [1, 2, 2.0, 2, 5]
    ];
    const ids = [];
    const timestamps = [];
    for (const [station, voice, mix, createdAt, updatedAt] of fixtures) {
      const stationVoice = await global.helpers.createStationVoice(global.resources, stations[station].id, voices[voice].id, mix);
      ids.push(stationVoice.id);
      timestamps.push([stationVoice.id, { created_at: createdAt, updated_at: updatedAt }]);
    }
    createMySQLExecutor().setTimestamps('station_voices', timestamps);
    return ids;
  };

  generateCrudTests(stationVoicesSchema, createDependencies);
  generateQueryTests(stationVoicesSchema, setupQueryTestData);
  generateValidationTests(stationVoicesSchema, createDependencies);

  describe('Duplicate Detection', () => {
    test('when creating duplicate station-voice pair, then returns 409', async () => {
      const station = await global.helpers.createStation(global.resources, 'DupStation');
      const voice = await global.helpers.createVoice(global.resources, 'DupVoice');
      const data = {
        station_id: station.id,
        voice_id: voice.id,
        mix_point: 2.5
      };

      const first = await global.api.apiCall('POST', '/station-voices', data);
      expect(first.status).toBe(201);
      global.resources.track('stationVoices', first.data.id);

      const duplicate = await global.api.apiCall('POST', '/station-voices', data);

      expect(duplicate.status).toBe(409);
      expect(duplicate.data.code).toBe('stationvoice.duplicate');
    });
  });

  describe('Station-Voice Audio', () => {
    const testAudio = '/tmp/test_jingle.wav';

    beforeAll(() => {
      global.helpers.createTestAudioFile(testAudio, 1);
    });

    afterAll(() => {
      global.helpers.cleanupTempFile(testAudio);
    });

    test('when uploading jingle, then attached', async () => {
      const station = await global.helpers.createStation(global.resources, 'AudioTestStation');
      const voice = await global.helpers.createVoice(global.resources, 'AudioTestVoice');
      const response = await global.api.apiCall('POST', '/station-voices', {
        station_id: station.id,
        voice_id: voice.id,
        mix_point: 1.5
      });
      expect(response.status).toBe(201);
      global.resources.track('stationVoices', response.data.id);

      const uploadResponse = await global.api.uploadFile(
        `/station-voices/${response.data.id}/audio`,
        {},
        testAudio,
        'jingle'
      );

      expect(uploadResponse.status).toBe(201);
    });

    test('when uploading a file that is not audio, then returns 422 undecodable_audio', async () => {
      const notAudio = `${global.helpers.uniqueName('/tmp/test_jingle_not_audio')}.mp3`;
      try {
        fs.writeFileSync(notAudio, 'this is not audio\n');
        const station = await global.helpers.createStation(global.resources, 'NotAudioStation');
        const voice = await global.helpers.createVoice(global.resources, 'NotAudioVoice');
        const stationVoice = await global.helpers.createStationVoice(global.resources, station.id, voice.id, 1.5);

        const uploadResponse = await global.api.uploadFile(
          `/station-voices/${stationVoice.id}/audio`,
          {},
          notAudio,
          'jingle'
        );

        expect(uploadResponse.status).toBe(422);
        expect(uploadResponse.data.errors).toEqual([
          expect.objectContaining({ field: 'jingle', code: 'undecodable_audio' })
        ]);
      } finally {
        global.helpers.cleanupTempFile(notAudio);
      }
    });

    test('when fetching, then audio fields present', async () => {
      const station = await global.helpers.createStation(global.resources, 'AudioFieldsStation');
      const voice = await global.helpers.createVoice(global.resources, 'AudioFieldsVoice');
      const response = await global.api.apiCall('POST', '/station-voices', {
        station_id: station.id,
        voice_id: voice.id,
        mix_point: 2.0
      });
      expect(response.status).toBe(201);
      global.resources.track('stationVoices', response.data.id);

      const getResponse = await global.api.apiCall('GET', `/station-voices/${response.data.id}`);

      expect(getResponse.status).toBe(200);
      expect(getResponse.data).toHaveProperty('audio_url');
      expect(typeof getResponse.data.audio_url).toBe('string');
      expect(getResponse.data).toHaveProperty('audio_file');
    });

    test('when filtering has_audio, then partitions by jingle presence', async () => {
      // Two voices on one station, only one with a jingle
      const station = await global.helpers.createStation(global.resources, 'HasAudioFilterStation');
      const voiceWith = await global.helpers.createVoice(global.resources, 'HasAudioFilterVoice1');
      const voiceWithout = await global.helpers.createVoice(global.resources, 'HasAudioFilterVoice2');

      const withJingle = await global.api.apiCall('POST', '/station-voices', {
        station_id: station.id,
        voice_id: voiceWith.id,
        mix_point: 1.0
      });
      const withoutJingle = await global.api.apiCall('POST', '/station-voices', {
        station_id: station.id,
        voice_id: voiceWithout.id,
        mix_point: 1.0
      });
      expect(withJingle.status).toBe(201);
      expect(withoutJingle.status).toBe(201);
      global.resources.track('stationVoices', withJingle.data.id);
      global.resources.track('stationVoices', withoutJingle.data.id);

      const uploadResponse = await global.api.uploadFile(
        `/station-voices/${withJingle.data.id}/audio`,
        {},
        testAudio,
        'jingle'
      );
      expect(uploadResponse.status).toBe(201);

      const withResponse = await global.api.apiCall(
        'GET',
        `/station-voices?filter[station_id]=${station.id}&filter[has_audio]=true`
      );
      expect(withResponse.status).toBe(200);
      expect(withResponse.data.data.map((sv) => sv.id)).toEqual([withJingle.data.id]);

      const withoutResponse = await global.api.apiCall(
        'GET',
        `/station-voices?filter[station_id]=${station.id}&filter[has_audio]=false`
      );
      expect(withoutResponse.status).toBe(200);
      expect(withoutResponse.data.data.map((sv) => sv.id)).toEqual([withoutJingle.data.id]);
    });

    test('when changing station or voice with a jingle, then returns 409 and keeps the pair', async () => {
      const station = await global.helpers.createStation(global.resources, 'JingleLockStation');
      const otherStation = await global.helpers.createStation(global.resources, 'JingleLockStation2');
      const voice = await global.helpers.createVoice(global.resources, 'JingleLockVoice');
      const otherVoice = await global.helpers.createVoice(global.resources, 'JingleLockVoice2');
      const stationVoice = await global.helpers.createStationVoice(global.resources, station.id, voice.id, 1.0);

      const uploadResponse = await global.api.uploadFile(
        `/station-voices/${stationVoice.id}/audio`,
        {},
        testAudio,
        'jingle'
      );
      expect(uploadResponse.status).toBe(201);

      for (const change of [{ station_id: otherStation.id }, { voice_id: otherVoice.id }]) {
        const conflict = await global.api.apiCall('PUT', `/station-voices/${stationVoice.id}`, change);
        expect(conflict.status).toBe(409);
        expect(conflict.data.code).toBe('stationvoice.jingle_locked');
      }

      const resend = await global.api.apiCall('PUT', `/station-voices/${stationVoice.id}`, {
        station_id: station.id,
        voice_id: voice.id,
        mix_point: 2.0
      });
      expect(resend.status).toBe(200);
      expect(resend.data).toMatchObject({ station_id: station.id, voice_id: voice.id, mix_point: 2.0 });

      const jingle = await global.api.apiCall('GET', `/station-voices/${stationVoice.id}/audio`, null, {
        responseType: 'arraybuffer'
      });
      expect(jingle.status).toBe(200);
    });

    test('when changing station or voice without a jingle, then moves the pair', async () => {
      const station = await global.helpers.createStation(global.resources, 'NoJingleMoveStation');
      const otherStation = await global.helpers.createStation(global.resources, 'NoJingleMoveStation2');
      const voice = await global.helpers.createVoice(global.resources, 'NoJingleMoveVoice');
      const otherVoice = await global.helpers.createVoice(global.resources, 'NoJingleMoveVoice2');
      const stationVoice = await global.helpers.createStationVoice(global.resources, station.id, voice.id, 1.0);

      const moved = await global.api.apiCall('PUT', `/station-voices/${stationVoice.id}`, {
        station_id: otherStation.id,
        voice_id: otherVoice.id
      });

      expect(moved.status).toBe(200);
      expect(moved.data).toMatchObject({ station_id: otherStation.id, voice_id: otherVoice.id });
    });
  });

  describe('Station-Voice Intro and Outro', () => {
    const speech = '/tmp/test_station_voice_segment.wav';
    const silence = '/tmp/test_station_voice_segment_silent.wav';

    beforeAll(() => {
      global.helpers.createTestAudioFile(speech, 2, 660);
      execFileSync('ffmpeg', ['-f', 'lavfi', '-i', 'anullsrc=r=48000:cl=mono:d=2', '-y', silence], { stdio: 'ignore' });
    });

    afterAll(() => {
      global.helpers.cleanupTempFile(speech);
      global.helpers.cleanupTempFile(silence);
    });

    const newStationVoice = async (name) => {
      const station = await global.helpers.createStation(global.resources, `${name}Station`);
      const voice = await global.helpers.createVoice(global.resources, `${name}Voice`);
      return global.helpers.createStationVoice(global.resources, station.id, voice.id, 1.0);
    };

    test.each(['intro', 'outro'])('when uploading the %s, then it is recorded, served and removable', async (segment) => {
      const stationVoice = await newStationVoice(`Segment_${segment}`);

      const missing = await global.api.apiCall('GET', `/station-voices/${stationVoice.id}/${segment}`);
      expect(missing.status).toBe(404);

      const upload = await global.api.uploadFile(`/station-voices/${stationVoice.id}/${segment}`, {}, speech, segment);
      expect(upload.status).toBe(201);

      const recorded = await global.api.apiCall('GET', `/station-voices/${stationVoice.id}`);
      expect(recorded.status).toBe(200);
      expect(recorded.data[`${segment}_file`]).toMatch(new RegExp(`_${segment}\\.wav$`));
      expect(recorded.data[`${segment}_duration_seconds`]).toBeCloseTo(2, 1);
      expect(recorded.data[`${segment}_url`]).toBe(`/station-voices/${stationVoice.id}/${segment}`);

      const served = await global.api.apiCall('GET', `/station-voices/${stationVoice.id}/${segment}`, null, {
        responseType: 'arraybuffer'
      });
      expect(served.status).toBe(200);

      const removed = await global.api.apiCall('DELETE', `/station-voices/${stationVoice.id}/${segment}`);
      expect(removed.status).toBe(204);
      const cleared = await global.api.apiCall('GET', `/station-voices/${stationVoice.id}`);
      expect(cleared.data[`${segment}_file`]).toBe('');
      expect(cleared.data[`${segment}_duration_seconds`]).toBeNull();
      expect(cleared.data[`${segment}_url`]).toBeNull();
      const gone = await global.api.apiCall('GET', `/station-voices/${stationVoice.id}/${segment}`);
      expect(gone.status).toBe(404);
    });

    test('when uploading a silent intro, then returns 422 silent_audio', async () => {
      const stationVoice = await newStationVoice('SilentIntro');

      const upload = await global.api.uploadFile(`/station-voices/${stationVoice.id}/intro`, {}, silence, 'intro');

      expect(upload.status).toBe(422);
      expect(upload.data.errors).toEqual([expect.objectContaining({ field: 'intro', code: 'silent_audio' })]);
    });

    test('when changing station with an outro, then returns 409 jingle_locked', async () => {
      const stationVoice = await newStationVoice('OutroLock');
      const otherStation = await global.helpers.createStation(global.resources, 'OutroLockStation2');
      const upload = await global.api.uploadFile(`/station-voices/${stationVoice.id}/outro`, {}, speech, 'outro');
      expect(upload.status).toBe(201);

      const conflict = await global.api.apiCall('PUT', `/station-voices/${stationVoice.id}`, { station_id: otherStation.id });

      expect(conflict.status).toBe(409);
      expect(conflict.data.code).toBe('stationvoice.jingle_locked');
    });

    test('when setting bed options, then they are stored and default to off', async () => {
      const stationVoice = await newStationVoice('BedOptions');
      const created = await global.api.apiCall('GET', `/station-voices/${stationVoice.id}`);
      expect(created.data).toMatchObject({ bed_loop: false, bed_fade_out: 0 });

      const updated = await global.api.apiCall('PUT', `/station-voices/${stationVoice.id}`, { bed_loop: true, bed_fade_out: 2.5 });

      expect(updated.status).toBe(200);
      expect(updated.data).toMatchObject({ bed_loop: true, bed_fade_out: 2.5 });
    });

    // The fixture files are 2 s of speech for the intro and outro, 3 s for a
    // story and 5 s for a jingle, so each length below is known in advance.
    const renderedSeconds = async (bulletinId) => {
      const audio = await global.api.apiCall('GET', `/bulletins/${bulletinId}/audio`, null, {
        responseType: 'arraybuffer'
      });
      expect(audio.status).toBe(200);
      const file = `${global.helpers.uniqueName('/tmp/test_segment_bulletin')}.wav`;
      try {
        fs.writeFileSync(file, Buffer.from(audio.data));
        const out = execFileSync('ffprobe', ['-v', 'error', '-show_entries', 'format=duration', '-of', 'csv=p=0', file], {
          encoding: 'utf-8'
        });
        return parseFloat(out);
      } finally {
        global.helpers.cleanupTempFile(file);
      }
    };

    const uploadSegments = async (stationVoiceId) => {
      for (const segment of ['intro', 'outro']) {
        const upload = await global.api.uploadFile(`/station-voices/${stationVoiceId}/${segment}`, {}, speech, segment);
        expect(upload.status).toBe(201);
      }
    };

    const expectBulletinSeconds = async (stationId, want) => {
      const bulletin = await global.helpers.generateBulletin(stationId);
      expect(bulletin.status).toBe(200);
      const seconds = await renderedSeconds(bulletin.data.id);
      expect(seconds).toBeCloseTo(want, 1);
      expect(bulletin.data.duration_seconds).toBeCloseTo(seconds, 1);
    };

    test('when a station-voice has an intro, outro, loop and fade-out, then its bulletin includes them', async () => {
      const { station, stationVoice } = await global.helpers.createBroadcastFixture(global.resources, {
        stationName: 'SegmentBulletinStation',
        voiceName: 'SegmentBulletinVoice',
        storyTitle: 'SegmentBulletinStory',
        pauseSeconds: 1.0,
        mixPoint: 1.0
      });
      await uploadSegments(stationVoice.id);
      const options = await global.api.apiCall('PUT', `/station-voices/${stationVoice.id}`, { bed_loop: true, bed_fade_out: 2.0 });
      expect(options.status).toBe(200);

      // Mix point 1, intro 2, pause 1, story 3, pause 1, outro 2, fade-out 2.
      await expectBulletinSeconds(station.id, 12);
    });

    test('when a station-voice has an intro and outro but no jingle, then the bulletin has them without a bed', async () => {
      const station = await global.helpers.createStation(global.resources, 'SegmentNoJingleStation', 4, 1.0);
      const voice = await global.helpers.createVoice(global.resources, 'SegmentNoJingleVoice');
      const stationVoice = await global.helpers.createStationVoice(global.resources, station.id, voice.id, 1.0);
      await global.helpers.createStoryWithAudio(global.resources, {
        title: global.helpers.uniqueName('SegmentNoJingleStory'),
        text: 'Story without a jingle',
        voice_id: voice.id,
        weekdays: 127,
        status: 'active'
      });
      await uploadSegments(stationVoice.id);
      const options = await global.api.apiCall('PUT', `/station-voices/${stationVoice.id}`, { bed_fade_out: 2.0 });
      expect(options.status).toBe(200);

      // Mix point 1, intro 2, pause 1, story 3, pause 1, outro 2; no bed to fade.
      await expectBulletinSeconds(station.id, 10);
    });

    test('when the stored story duration is 0, then the bulletin length and fade come from the audio', async () => {
      const { station, stationVoice, story } = await global.helpers.createBroadcastFixture(global.resources, {
        stationName: 'ZeroDurationStation',
        voiceName: 'ZeroDurationVoice',
        storyTitle: 'ZeroDurationStory',
        mixPoint: 1.0
      });
      const options = await global.api.apiCall('PUT', `/station-voices/${stationVoice.id}`, { bed_loop: true, bed_fade_out: 2.0 });
      expect(options.status).toBe(200);
      createMySQLExecutor().execSQL(`UPDATE stories SET duration_seconds = 0 WHERE id = ${Number(story.id)}`);

      // Mix point 1, story 3, fade-out 2.
      await expectBulletinSeconds(station.id, 6);
    });
  });

  describe('Foreign Key Validation', () => {
    test('when station_id references a missing resource, then returns 422', async () => {
      const voice = await global.helpers.createVoice(global.resources, 'FKValidationVoice');

      const response = await global.api.apiCall('POST', '/station-voices', {
        station_id: 999999,
        voice_id: voice.id,
        mix_point: 2.0
      });

      expect(response.status).toBe(422);
      expect(response.data.errors).toEqual([expect.objectContaining({ field: 'station_id', code: 'not_found' })]);
    });

    test('when voice_id references a missing resource, then returns 422', async () => {
      const station = await global.helpers.createStation(global.resources, 'FKValidationStation');

      const response = await global.api.apiCall('POST', '/station-voices', {
        station_id: station.id,
        voice_id: 999999,
        mix_point: 2.0
      });

      expect(response.status).toBe(422);
      expect(response.data.errors).toEqual([expect.objectContaining({ field: 'voice_id', code: 'not_found' })]);
    });
  });
});

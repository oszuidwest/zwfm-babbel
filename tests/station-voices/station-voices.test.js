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
      // [station index, voice index, created_at, updated_at]
      [2, 1, 1, 4],
      [0, 3, 0, 6],
      [3, 0, 3, 7],
      [1, 2, 2, 5]
    ];
    const ids = [];
    const timestamps = [];
    for (const [station, voice, createdAt, updatedAt] of fixtures) {
      const stationVoice = await global.helpers.createStationVoice(global.resources, stations[station].id, voices[voice].id);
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
        voice_id: voice.id
      };

      const first = await global.api.apiCall('POST', '/station-voices', data);
      expect(first.status).toBe(201);
      global.resources.track('stationVoices', first.data.id);

      const duplicate = await global.api.apiCall('POST', '/station-voices', data);

      expect(duplicate.status).toBe(409);
      expect(duplicate.data.code).toBe('stationvoice.duplicate');
    });
  });

  describe('Station-Voice Pair', () => {
    test('when changing station or voice, then moves the pair', async () => {
      const station = await global.helpers.createStation(global.resources, 'PairMoveStation');
      const otherStation = await global.helpers.createStation(global.resources, 'PairMoveStation2');
      const voice = await global.helpers.createVoice(global.resources, 'PairMoveVoice');
      const otherVoice = await global.helpers.createVoice(global.resources, 'PairMoveVoice2');
      const stationVoice = await global.helpers.createStationVoice(global.resources, station.id, voice.id);

      const moved = await global.api.apiCall('PUT', `/station-voices/${stationVoice.id}`, {
        station_id: otherStation.id,
        voice_id: otherVoice.id
      });

      expect(moved.status).toBe(200);
      expect(moved.data).toMatchObject({ station_id: otherStation.id, voice_id: otherVoice.id });
    });
  });

  describe('Foreign Key Validation', () => {
    test('when station_id references a missing resource, then returns 422', async () => {
      const voice = await global.helpers.createVoice(global.resources, 'FKValidationVoice');

      const response = await global.api.apiCall('POST', '/station-voices', {
        station_id: 999999,
        voice_id: voice.id,
        voice_id: voice.id
      });

      expect(response.status).toBe(422);
      expect(response.data.errors).toEqual([expect.objectContaining({ field: 'station_id', code: 'not_found' })]);
    });

    test('when voice_id references a missing resource, then returns 422', async () => {
      const station = await global.helpers.createStation(global.resources, 'FKValidationStation');

      const response = await global.api.apiCall('POST', '/station-voices', {
        station_id: station.id,
        voice_id: 999999
      });

      expect(response.status).toBe(422);
      expect(response.data.errors).toEqual([expect.objectContaining({ field: 'voice_id', code: 'not_found' })]);
    });
  });
});

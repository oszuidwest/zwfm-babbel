const stationsSchema = require('../lib/schemas/stations.schema');
const { generateCrudTests, generateQueryTests, generateValidationTests } = require('../lib/generators');
const { createMySQLExecutor } = require('../lib/MySQLHelper');

describe('Stations', () => {
  // Every two sortable fields order some pair of fixtures oppositely, so a
  // field mapped to another field's column fails a sort test. name, the
  // default sort key, lists them as 1, 0, 3, 2; id rises with the fixture
  // index.
  const setupQueryTestData = async () => {
    const fixtures = [
      // [name, created_at, updated_at]
      ['B', 3, 4],
      ['A', 0, 6],
      ['D', 2, 7],
      ['C', 1, 5]
    ];
    const ids = [];
    const timestamps = [];
    for (const [index, [letter, createdAt, updatedAt]] of fixtures.entries()) {
      const station = await global.helpers.createStation(global.resources, `QuerySort${letter}_${index < 3 ? 'querykeep' : 'querydrop'}`);
      ids.push(station.id);
      timestamps.push([station.id, { created_at: createdAt, updated_at: updatedAt }]);
    }
    createMySQLExecutor().setTimestamps('stations', timestamps);
    return ids;
  };

  generateCrudTests(stationsSchema);
  generateQueryTests(stationsSchema, setupQueryTestData);
  generateValidationTests(stationsSchema);

  describe('Station Dependencies', () => {
    let stationId;
    let voiceId;

    beforeAll(async () => {
      const station = await global.helpers.createStation(global.resources, 'DependencyTestStation');
      stationId = station.id;

      const voice = await global.helpers.createVoice(global.resources, 'DependencyTestVoice');
      voiceId = voice.id;
    });

    test('when deleting station with station-voices, then returns dependency conflict', async () => {
      const svResponse = await global.api.apiCall('POST', '/station-voices', {
        station_id: stationId,
        voice_id: voiceId
      });
      expect(svResponse.status).toBe(201);

      global.resources.track('stationVoices', svResponse.data.id);

      const deleteResponse = await global.api.apiCall('DELETE', `/stations/${stationId}`);

      expect(deleteResponse.status).toBe(409);
      expect(deleteResponse.data.code).toBe('station.has_dependencies');
    });
  });

  describe('Station Request Body', () => {
    test('when body has the removed pause_seconds field, then returns 400', async () => {
      const response = await global.api.apiCall('POST', '/stations', {
        name: `PauseRejectTest_${Date.now()}`,
        pause_seconds: 2.0
      });

      expect(response.status).toBe(400);
      expect(response.data.errors).toEqual([
        expect.objectContaining({ field: 'pause_seconds', code: 'unknown_field' })
      ]);
    });
  });
});

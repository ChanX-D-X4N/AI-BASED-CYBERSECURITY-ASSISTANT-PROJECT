const { mongoose } = require('../lib/mongodb');

const alertSchema = new mongoose.Schema({
  scanId: { type: mongoose.Schema.Types.ObjectId, ref: 'Scan', required: true, index: true },
  title: { type: String, required: true },
  detail: { type: String, required: true },
  verdict: { type: String, enum: ['Safe', 'Suspicious', 'High Risk'], required: true },
}, { timestamps: true });

module.exports = mongoose.models.Alert || mongoose.model('Alert', alertSchema);

// backend/src/config/rabbitmq.js
import amqp from 'amqplib';

const RABBITMQ_URL = process.env.RABBITMQ_URL || 'amqp://localhost:5672';
export const VOTE_QUEUE = 'vote_mempool';

let connection = null;
let channel = null;

export const connectRabbitMQ = async () => {
  try {
    connection = await amqp.connect(RABBITMQ_URL);
    channel = await connection.createChannel();

    await channel.assertQueue(VOTE_QUEUE, { durable: true });

    console.log('RabbitMQ Message Broker Connected');
    return channel;
  } catch (error) {
    console.error('RabbitMQ Connection Failed:', error.message);
    setTimeout(connectRabbitMQ, 5000);
  }
};

export const getChannel = () => {
  if (!channel) throw new Error('RabbitMQ Channel not initialized.');
  return channel;
};

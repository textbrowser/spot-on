/*
** Copyright (c) 2023, Alexis Megas.
** All rights reserved.
**
** Redistribution and use in source and binary forms, with or without
** modification, are permitted provided that the following conditions
** are met:
** 1. Redistributions of source code must retain the above copyright
**    notice, this list of conditions and the following disclaimer.
** 2. Redistributions in binary form must reproduce the above copyright
**    notice, this list of conditions and the following disclaimer in the
**    documentation and/or other materials provided with the distribution.
** 3. The name of the author may not be used to endorse or promote products
**    derived from FortunateQ without specific prior written permission.
**
** FORTUNATEQ IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
** IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
** OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
** IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
** INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
** NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
** DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
** THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
** (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
** FORTUNATEQ, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

#ifndef _fortunate_q_h_
#define _fortunate_q_h_

#include "aes256.h"

#include <QCryptographicHash>
#include <QElapsedTimer>
#include <QFile>
#include <QHostAddress>
#include <QSslSocket>
#include <QTimer>
#include <QtDebug>

static int MIN_POOL_SIZE = 64;
static int POOLS = 32;

class counter_q
{
 public:
  counter_q(void)
  {
    m_l = m_r = 0;
  }

  QByteArray value(void) const
  {
    QByteArray value(16, 0);

    memcpy(value.data(), &m_l, 8);
    memcpy(8 + value.data(), &m_r, 8);
    return value;
  }

  bool is_zero(void) const
  {
    return m_l == 0 && m_r == 0;
  }

  void increment(void)
  {
    m_r += 1;

    if(m_r == 0)
      m_l += 1;
  }

 private:
  quint64 m_l = 0;
  quint64 m_r = 0;
};

class fortunate_q: public QObject
{
  Q_OBJECT

 public:
  enum class cryptographic_hash_algorithm
  {
    Keccak_256 = QCryptographicHash::Keccak_256,
    Sha256 = QCryptographicHash::Sha256,
    Sha3_256 = QCryptographicHash::Sha3_256
  };

  fortunate_q
    (QObject *parent,
     const QByteArray &key,
     const cryptographic_hash_algorithm hash_algorithm):QObject(parent)
  {
    m_R = initialize_prng(key, QCryptographicHash::Algorithm(hash_algorithm));
    m_source_indices.resize(POOLS);
    m_tcp_socket_connection_timer.setInterval(500);
  }

  ~fortunate_q()
  {
    m_file.close();
    m_file_timer.stop();
    m_periodic_write_timer.stop();
    m_tcp_socket.abort();
    m_tcp_socket_connection_timer.stop();
  }

  QByteArray random_data(bool &error, const int n)
  {
    return random_data(error, n, m_R);
  }

  void set_file_peer(const QString &file_name, const int read_interval)
  {
    if(file_name.trimmed().isEmpty() || read_interval < 1)
      {
	m_file.close();
	m_file_timer.stop();
	return;
      }

    m_file.close();
    m_file.setFileName(file_name);
    m_file_timer.stop();

    if(m_file.open(QIODevice::ReadOnly | QIODevice::Unbuffered))
      {
	connect(&m_file_timer,
		&QTimer::timeout,
		this,
		&fortunate_q::slot_file_ready_read,
		Qt::UniqueConnection);
	m_file_timer.start(read_interval);
      }
    else
      qDebug() << tr("Cannot open '%1'.").arg(file_name);
  }

  void set_maximum_pool_buffer_size(const int size)
  {
    m_maximum_pool_buffer_size = qMax(1, size);
  }

  void set_maximum_read_device_loops(const int loops)
  {
    m_loops = qMax(1, loops);
  }

  void set_send_byte(const char byte, const int interval)
  {
    /*
    ** Some devices require periodic data.
    */

    if(interval < 1)
      {
	m_periodic_write_timer.stop();
	return;
      }

    connect(&m_periodic_write_timer,
	    &QTimer::timeout,
	    this,
	    &fortunate_q::slot_send_byte,
	    Qt::UniqueConnection);
    m_periodic_write_timer.start(interval);
    m_send_byte[0] = byte;
  }

  void set_tcp_peer
    (const QString &address,
     const bool ignore_tcp_socket_tls_errors,
     const bool tls,
     const quint16 port)
  {
    if(address.trimmed().isEmpty())
      {
	m_tcp_socket.abort();
	m_tcp_socket_connection_timer.stop();
	return;
      }

    m_ignore_tcp_socket_tls_errors = ignore_tcp_socket_tls_errors;
    m_tcp_address = address.trimmed();
    m_tcp_port = port;
    m_tcp_socket_tls = tls;
    connect(&m_tcp_socket,
	    &QSslSocket::connected,
	    this,
	    &fortunate_q::slot_tcp_socket_connected,
	    Qt::UniqueConnection);
    connect(&m_tcp_socket,
	    &QSslSocket::disconnected,
	    this,
	    &fortunate_q::slot_tcp_socket_disconnected,
	    Qt::UniqueConnection);
    connect(&m_tcp_socket,
	    &QSslSocket::readyRead,
	    this,
	    &fortunate_q::slot_tcp_socket_ready_read,
	    Qt::UniqueConnection);
    connect(&m_tcp_socket,
	    SIGNAL(sslErrors(const QList<QSslError> &)),
	    this,
	    SLOT(slot_tcp_socket_ssl_erros(const QList<QSslError> &)),
	    Qt::UniqueConnection);
    connect(&m_tcp_socket_connection_timer,
	    &QTimer::timeout,
	    this,
	    &fortunate_q::slot_tcp_socket_disconnected,
	    Qt::UniqueConnection);
    m_tcp_socket.abort();
    m_tcp_socket_connection_timer.start();
  }

 private:
  enum class Devices
  {
    FILE = 0,
    TCP = 1
  };

  struct generator_state
  {
    QByteArray m_key;
    QCryptographicHash::Algorithm m_hash_algorithm;
    counter_q m_counter;
  };

  struct prng_state
  {
    QCryptographicHash::Algorithm m_hash_algorithm;
    QElapsedTimer m_last_reseed;
    QVector<QByteArray> m_P;
    generator_state m_G;
#if !defined(FORTUNATE_Q_INT128) || !defined(__SIZEOF_INT128__)
    quint64 m_reseed_cnt;
#else
    unsigned __int128 m_reseed_cnt;
#endif
  };

  QFile m_file;
  QSslSocket m_tcp_socket;
  QString m_tcp_address;
  QTimer m_file_timer;
  QTimer m_periodic_write_timer;
  QTimer m_tcp_socket_connection_timer;
  QVector<int> m_source_indices;
  bool m_ignore_tcp_socket_tls_errors = false;
  bool m_tcp_socket_tls = false;
  char m_send_byte[1] = {0};
  int m_loops = 5;
  int m_maximum_pool_buffer_size = 1000;
  prng_state m_R; // The magic pseudo-random number generator.
  quint16 m_tcp_port = 0;

  static QByteArray E(const QByteArray &C, const QByteArray &K)
  {
    aes256 aes(K.toHex().constData());
    auto const string(std::string(C.toHex().constData()));

    return QByteArray::fromHex
      (aes256::to_hex(aes.encrypt_block(aes256::from_hex(string))).data());
  }

  static QByteArray generate_blocks(const int k, generator_state &G)
  {
    QByteArray r;

    if(!G.m_counter.is_zero())
      for(int i = 1; i <= k; i++)
	{
	  r += E(G.m_counter.value(), G.m_key);
	  G.m_counter.increment();
	}

    return r;
  }

  static QByteArray pseudo_random_data(const int n, generator_state &G)
  {
    QByteArray r;

    if(0 <= n && 1048576 >= n)
      {
	r = generate_blocks(qCeil(n / 16.0), G).mid(0, n);
	G.m_key = generate_blocks(2, G);
      }

    return r;
  }

  static QByteArray random_data(bool &error, const int n, prng_state &R)
  {
    error = false;

    if(0 > n || 1048576 < n)
      {
	error = true;
	return QByteArray();
      }

    if(MIN_POOL_SIZE <= R.m_P.value(0).size() ||
       R.m_last_reseed.elapsed() > 100 ||
       R.m_last_reseed.isValid() == false)
      {
	QByteArray s;

	R.m_reseed_cnt += 1;

	for(int i = 0; i < R.m_P.size(); i++)
	  {
#if !defined(FORTUNATE_Q_INT128) || !defined(__SIZEOF_INT128__)
	    auto const m = R.m_reseed_cnt % (static_cast<quint64> (1) << i);
#else
	    auto const m = R.m_reseed_cnt %
	      (static_cast<unsigned __int128> (1) << i);
#endif

	    if(m == 0)
	      {
		s += QCryptographicHash::hash(R.m_P[i], R.m_hash_algorithm);
		R.m_P[i].clear();
	      }
	  }

	reseed(s, R.m_G);
	R.m_last_reseed.start();
      }

    if(R.m_reseed_cnt == 0)
      {
	error = true;
	return QByteArray(); // Error!
      }
    else
      {
	auto const r = pseudo_random_data(n, R.m_G);

	error = n != r.size() ? true : false;
	return r;
      }
  }

  static generator_state initialize_generator
    (const QByteArray &key, const QCryptographicHash::Algorithm hash_algorithm)
  {
    /*
    ** What is a zero key?
    */

    return generator_state{key, hash_algorithm, counter_q()};
  }

  static prng_state initialize_prng
    (const QByteArray &key, const QCryptographicHash::Algorithm hash_algorithm)
  {
    prng_state R;

    R.m_G = initialize_generator(key, hash_algorithm);
    R.m_P.resize(POOLS);
    R.m_hash_algorithm = hash_algorithm;
    R.m_reseed_cnt = 0;
    return R;
  }

  static void reseed(const QByteArray &s, generator_state &G)
  {
    G.m_counter.increment();
    G.m_key = QCryptographicHash::hash(G.m_key + s, G.m_hash_algorithm);
  }

  void process_device(QIODevice *device, const int i, const int s)
  {
    if(device && device->isOpen())
      {
	auto loops = m_loops;

	do
	  {
	    auto const e(device->read(32));

	    if(e.isEmpty())
	      break;

	    if(i < m_R.m_P.size())
	      {
		auto const data(QByteArray::number(s) +
				QByteArray::number(e.size()) +
				e);
		auto const size = qMax
		  (0, -m_R.m_P[i].size() + m_maximum_pool_buffer_size);

		m_R.m_P[i] += data.left(size);
		emit pool_filled(i, s);
	      }

	    if(qobject_cast<QFile *> (device))
	      break;

	    loops -=1;
	  }
	while(device->bytesAvailable() > 0 && loops > 0);
      }
  }

 private slots:
  void slot_file_ready_read(void)
  {
    auto const s = static_cast<int> (Devices::FILE);

    m_source_indices[s] = (m_source_indices[s] + 1) % POOLS;
    process_device(&m_file, m_source_indices[s], s);
  }

  void slot_send_byte(void)
  {
    if(m_tcp_socket.state() == QAbstractSocket::ConnectedState)
      m_tcp_socket.write(m_send_byte, 1);
  }

  void slot_tcp_socket_connected(void)
  {
    m_tcp_socket_connection_timer.stop();
  }

  void slot_tcp_socket_disconnected(void)
  {
    if(m_tcp_socket.state() == QAbstractSocket::UnconnectedState)
      {
	if(m_tcp_socket_tls)
	  m_tcp_socket.connectToHostEncrypted(m_tcp_address, m_tcp_port);
	else
	  m_tcp_socket.connectToHost(m_tcp_address, m_tcp_port);

	m_ignore_tcp_socket_tls_errors ?
	  m_tcp_socket.ignoreSslErrors() : (void) 0;
	m_tcp_socket_connection_timer.start();
      }
  }

  void slot_tcp_socket_ready_read(void)
  {
    auto const s = static_cast<int> (Devices::TCP);

    m_source_indices[s] = (m_source_indices[s] + 1) % POOLS;
    process_device(&m_tcp_socket, m_source_indices[s], s);
  }

  void slot_tcp_socket_ssl_erros(const QList<QSslError> &errors)
  {
    Q_UNUSED(errors);
    m_ignore_tcp_socket_tls_errors ?
      m_tcp_socket.ignoreSslErrors() : (void) 0;
  }

 signals:
  void pool_filled(const int index, const int source);
};

#endif

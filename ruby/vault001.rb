#!/usr/bin/env ruby
# frozen_string_literal: true
# Vault001 for Ruby 3.0+. Standard library only. Format: see SPEC.md
require 'openssl'
require 'securerandom'
require 'stringio'

module Vault001
  class Error < StandardError; end

  MAGIC = 'VAULT001'.b
  INFO = 'vault.mjs v1'
  TAG = 16
  CHUNK = 1_048_576
  HEADER = 72

  module_function

  # Returns a new random key as text. Store it safely: it cannot be recovered.
  def generate_key = "vault-key-1:#{SecureRandom.hex(32)}"

  # Encrypts a string held in memory.
  def encrypt(key, data) = in_memory(:encrypt_stream, key, data)

  # Decrypts a string. Raises Vault001::Error if the key is wrong or the data was altered.
  def decrypt(key, data) = in_memory(:decrypt_stream, key, data)

  # Encrypts a file of any size in constant memory. Never overwrites.
  def encrypt_file(key, input, output) = on_files(:encrypt_stream, key, input, output)

  # Decrypts a file. The output appears only if every check passes.
  def decrypt_file(key, input, output) = on_files(:decrypt_stream, key, input, output)

  def parse_key(text)
    match = /\Avault-key-1:([0-9a-f]{64})\z/.match(text.strip) or raise Error, 'This is not a valid key.'
    [match[1]].pack('H*')
  end

  def derive(master, salt)
    out = OpenSSL::KDF.hkdf(master, salt: salt, info: INFO, length: 64, hash: 'SHA512')
    [out.byteslice(0, 32), out.byteslice(32, 32)]
  end

  def cipher(mode, key, index, last, header)
    raise Error, 'The file is too large.' if index > 0xFFFFFFFF

    c = OpenSSL::Cipher.new('aes-256-gcm').public_send(mode)
    c.key = key
    c.iv = ("\0".b * 7) + [index, last ? 1 : 0].pack('NC')
    yield c if block_given?
    c.auth_data = header
    c
  end

  # Yields block, index, last. Empty input yields one empty block.
  def each_block(io, size)
    current = io.read(size) || ''.b
    index = 0
    loop do
      following = current.bytesize == size ? (io.read(size) || ''.b) : ''.b
      yield current, index, following.empty?
      return if following.empty?

      current = following
      index += 1
    end
  end

  def encrypt_stream(key, input, output)
    master = parse_key(key)
    salt = SecureRandom.bytes(32)
    file_key, check = derive(master, salt)
    header = MAGIC + salt + check
    output.write(header)
    each_block(input, CHUNK) do |block, index, last|
      c = cipher(:encrypt, file_key, index, last, header)
      data = block.empty? ? ''.b : c.update(block)
      output.write(data + c.final + c.auth_tag(TAG))
    end
  end

  def decrypt_stream(key, input, output)
    master = parse_key(key)
    header = input.read(HEADER) || ''.b
    raise Error, 'This is not a Vault001 file.' if header.bytesize < HEADER || header.byteslice(0, 8) != MAGIC

    file_key, check = derive(master, header.byteslice(8, 32))
    raise Error, 'Wrong key, or the file is damaged.' unless OpenSSL.fixed_length_secure_compare(check, header.byteslice(40, 32))

    each_block(input, CHUNK + TAG) do |block, index, last|
      size = block.bytesize - TAG
      raise Error, 'The file was damaged or altered.' if size.negative?

      begin
        c = cipher(:decrypt, file_key, index, last, header) { |d| d.auth_tag = block.byteslice(size, TAG) }
        data = size.zero? ? ''.b : c.update(block.byteslice(0, size))
        output.write(data + c.final)
      rescue OpenSSL::Cipher::CipherError
        raise Error, 'The file was damaged or altered.'
      end
    end
  end

  def in_memory(run, key, data)
    out = StringIO.new(String.new(encoding: Encoding::BINARY))
    send(run, key, StringIO.new(data.b), out)
    out.string
  end

  # The output gets its real name only after everything has succeeded.
  def on_files(run, key, input, output)
    raise Error, "#{output} already exists." if File.exist?(output)

    temp = "#{output}.#{SecureRandom.hex(6)}.tmp"
    File.open(input, 'rb') do |src|
      File.open(temp, File::WRONLY | File::CREAT | File::EXCL | File::BINARY, 0o600) do |dst|
        send(run, key, src, dst)
        dst.fsync
      end
    end
    File.rename(temp, output)
  ensure
    File.delete(temp) if temp && File.exist?(temp)
  end

  def main(args)
    command, key_path, input, output = args
    if command == 'keygen' && args.size == 2
      File.open(key_path, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |f| f.puts generate_key }
      puts "Key saved to #{key_path}. Back it up: without it, your files cannot be recovered."
    elsif command == 'encrypt' && [3, 4].include?(args.size)
      encrypt_file(File.read(key_path), input, output || "#{input}.vault")
    elsif command == 'decrypt' && [3, 4].include?(args.size)
      default = input.end_with?('.vault') ? input.delete_suffix('.vault') : "#{input}.decrypted"
      decrypt_file(File.read(key_path), input, output || default)
    else
      raise Error, 'Usage: vault001 keygen KEYFILE | encrypt KEYFILE FILE [OUTPUT] | decrypt KEYFILE FILE [OUTPUT]'
    end
  end
end

if $PROGRAM_NAME == __FILE__
  begin
    Vault001.main(ARGV)
  rescue Vault001::Error, SystemCallError, ArgumentError => e
    abort "Error: #{e.message}"
  end
end
